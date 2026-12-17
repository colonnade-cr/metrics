require "http/server"
require "./spec_helper"

private def make_service_metrics_session(pool : Querious::Columnar::MemoryPool, err_rate : Float64) : {Querious::Session, Querious::Columnar::RecordBatch}
  session = Querious::Session.new(Querious::RuntimeEnv.new(memory_pool: pool))
  schema = Querious::Columnar::Schema.new([
    Querious::Columnar::Field.new("service", Querious::Columnar::DataType.utf8_view, nullable: false),
    Querious::Columnar::Field.new("error_rate", Querious::Columnar::DataType.float64, nullable: false),
  ])
  cols = [
    Querious::Columnar::Utf8ViewArray.from_values(["checkout", "auth"], pool: pool).as(Querious::Columnar::ColumnArray),
    Querious::Columnar::Float64Array.from_values([err_rate, 0.01], pool: pool).as(Querious::Columnar::ColumnArray),
  ]
  batch = Querious::Columnar::RecordBatch.new(schema, cols)
  session.register_batches("service_health", schema, [batch])
  {session, batch}
end

describe Querious::Rules do
  it "evaluates RecordingRules and materializes results into a queryable target table" do
    pool = Querious::Columnar::MemoryPool.new
    session, batch = make_service_metrics_session(pool, 0.15)
    engine = Querious::Rules::RulesEngine.new(session, pool: pool)

    begin
      rule = Querious::Rules::RecordingRule.new(
        name: "high_error_services",
        sql: "SELECT service, error_rate FROM service_health WHERE error_rate > 0.05",
        target_table: "recorded_high_errors",
        interval: 30.seconds,
      )
      engine.add_recording_rule(rule)

      rows_written = engine.evaluate_recording_rule(rule)
      rows_written.should eq(1_i64)

      # Target table is now registered and queryable via SQL
      out_batches = session.collect(session.sql("SELECT service, error_rate FROM recorded_high_errors"))
      begin
        out_batches.sum(&.row_count).should eq(1)
        String.new(out_batches[0][0].as(Querious::Columnar::Utf8ViewArray).raw_bytes(0)).should eq("checkout")
      ensure
        out_batches.each(&.release)
      end
    ensure
      engine.close
      batch.release
    end
    pool.used_bytes.should eq(0_i64)
  end

  it "drives AlertRule Pending -> Firing -> Resolved state machine with fingerprint dedup, silences, and Webhook/Slack/Callback sinks" do
    pool = Querious::Columnar::MemoryPool.new
    session, batch = make_service_metrics_session(pool, 0.25)

    received_findings = [] of Querious::Rules::AlertFinding
    webhook_payloads = [] of String

    # Local HTTP server simulating a Slack webhook endpoint
    webhook_server = HTTP::Server.new do |ctx|
      webhook_payloads << (ctx.request.body.try(&.gets_to_end) || "")
      ctx.response.status = HTTP::Status::OK
      ctx.response.print("ok")
    end
    addr = webhook_server.bind_tcp("127.0.0.1", 0)
    spawn { webhook_server.listen rescue nil }
    Fiber.yield

    engine = Querious::Rules::RulesEngine.new(session, pool: pool)
    engine.on_finding { |f| received_findings << f }
    engine.add_sink(Querious::Rules::WebhookAlertSink.new("http://127.0.0.1:#{addr.port}/hook", format: :slack))

    begin
      rule = Querious::Rules::AlertRule.new(
        name: "HighErrorRate",
        sql: "SELECT service, error_rate FROM service_health",
        condition: Querious::Rules::AlertCondition.threshold("error_rate", Querious::Rules::ComparisonOp::GreaterThan, 0.10),
        interval: 10.seconds,
        for_duration: 60.seconds,
        severity: "critical",
        annotations: {"summary" => "Checkout error rate exceeded 10%"},
        tenant_id: "acme",
        group_by_columns: ["service"],
      )
      engine.add_alert_rule(rule)

      t0 = Time.utc(2026, 6, 1, 12, 0, 0)

      # Evaluation 1: enters Pending (for_duration = 60s not yet elapsed)
      res1 = engine.evaluate_alert_rule(rule, at: t0)
      res1.size.should eq(1)
      res1[0].state.should eq(Querious::Rules::AlertState::Pending)
      res1[0].labels["service"].should eq("checkout")
      received_findings.should be_empty

      # Evaluation 2 (30s later): still Pending
      res2 = engine.evaluate_alert_rule(rule, at: t0 + 30.seconds)
      res2[0].state.should eq(Querious::Rules::AlertState::Pending)
      received_findings.should be_empty

      # Evaluation 3 (65s later): transitions to Firing and notifies sinks once
      res3 = engine.evaluate_alert_rule(rule, at: t0 + 65.seconds)
      res3[0].state.should eq(Querious::Rules::AlertState::Firing)
      received_findings.size.should eq(1)
      received_findings[0].state.should eq(Querious::Rules::AlertState::Firing)
      webhook_payloads.size.should eq(1)
      slack_json = JSON.parse(webhook_payloads[0])
      slack_json["text"].as_s.should contain("[FIRING][CRITICAL] HighErrorRate")

      # Evaluation 4 (75s later): still Firing -> fingerprint deduplication suppresses repeat notification
      res4 = engine.evaluate_alert_rule(rule, at: t0 + 75.seconds)
      res4[0].state.should eq(Querious::Rules::AlertState::Firing)
      res4[0].fingerprint.should eq(res3[0].fingerprint)
      received_findings.size.should eq(1)

      # Replace table with healthy values -> transitions to Resolved and notifies sinks
      batch2_cols = [
        Querious::Columnar::Utf8ViewArray.from_values(["checkout", "auth"], pool: pool).as(Querious::Columnar::ColumnArray),
        Querious::Columnar::Float64Array.from_values([0.01, 0.01], pool: pool).as(Querious::Columnar::ColumnArray),
      ]
      batch2 = Querious::Columnar::RecordBatch.new(batch.schema, batch2_cols)
      session.register_batches("service_health", batch.schema, [batch2])
      begin
        res5 = engine.evaluate_alert_rule(rule, at: t0 + 90.seconds)
        res5.size.should eq(1)
        res5[0].state.should eq(Querious::Rules::AlertState::Resolved)
        received_findings.size.should eq(2)
        received_findings[1].state.should eq(Querious::Rules::AlertState::Resolved)
      ensure
        batch2.release
      end

      # Re-trigger under an active regex Silence -> state becomes Firing, but notification is suppressed
      session.register_batches("service_health", batch.schema, [batch])
      silence = Querious::Rules::Silence.new(
        id: "sil-1",
        matchers: [Querious::Rules::LabelMatcher.new("service", "^check.*", is_regex: true)],
        starts_at: t0 + 100.seconds,
        ends_at: t0 + 300.seconds,
      )
      engine.add_silence(silence)

      instant_rule = Querious::Rules::AlertRule.new(
        name: "InstantCheckoutAlert",
        sql: "SELECT service, error_rate FROM service_health",
        condition: Querious::Rules::AlertCondition.threshold("error_rate", Querious::Rules::ComparisonOp::GreaterThan, 0.10),
        for_duration: Time::Span.zero,
        group_by_columns: ["service"],
      )
      engine.add_alert_rule(instant_rule)
      silenced_res = engine.evaluate_alert_rule(instant_rule, at: t0 + 120.seconds)
      silenced_res[0].state.should eq(Querious::Rules::AlertState::Firing)
      silenced_res[0].silenced?.should be_true
      received_findings.size.should eq(2) # no new notification sent while silenced
    ensure
      engine.close
      webhook_server.close rescue nil
      batch.release
    end
    pool.used_bytes.should eq(0_i64)
  end

  it "retains MaterializedTargetTable snapshots safely under concurrent append eviction with zero leaks" do
    with_checked_pool do |pool|
      schema = Querious::Columnar::Schema.new([
        Querious::Columnar::Field.new("id", Querious::Columnar::DataType.int64, nullable: false),
        Querious::Columnar::Field.new("msg", Querious::Columnar::DataType.utf8_view, nullable: false),
      ])

      make_batch = ->(base : Int64) do
        Querious::Columnar::RecordBatch.new(schema, [
          Querious::Columnar::Int64Array.from_values([base, base + 1_i64], pool: pool),
          Querious::Columnar::Utf8ViewArray.from_values(["payload-long-string-#{base}", "payload-long-string-#{base + 1}"], pool: pool),
        ] of Querious::Columnar::ColumnArray)
      end

      table = Querious::Rules::MaterializedTargetTable.new(schema, max_batches: 2)
      begin
        # Seed 2 batches
        table.append([make_batch.call(1_i64), make_batch.call(3_i64)])
        table.batch_count.should eq(2)

        # 1. Deterministic eviction while scan is in flight (between scan & execute, and during stream drain)
        plan = table.scan(nil, [] of Querious::LogicalExpr, nil)

        # Evict BOTH original batches from the table BEFORE executing the scan!
        table.append([make_batch.call(100_i64), make_batch.call(200_i64), make_batch.call(300_i64)])
        table.batch_count.should eq(2)

        ctx = Querious::TaskContext.new(Querious::RuntimeEnv.new(memory_pool: pool))
        stream = plan.execute(0, ctx)
        seen_ids = [] of Int64
        seen_msgs = [] of String
        stream.each_batch do |b|
          # Evict again while mid-stream!
          table.append([make_batch.call(400_i64)])
          ids = b["id"].as(Querious::Columnar::Int64Array)
          msgs = b["msg"].as(Querious::Columnar::Utf8ViewArray)
          b.row_count.times do |i|
            seen_ids << ids[i].not_nil!
            seen_msgs << msgs[i].not_nil!
          end
          b.release
        end
        seen_ids.should eq([1_i64, 2_i64, 3_i64, 4_i64])
        seen_msgs[0].should eq("payload-long-string-1")
        seen_msgs[3].should eq("payload-long-string-4")

        # 2. Early stream close deterministically releases retained snapshot batches
        early_plan = table.scan(nil, [] of Querious::LogicalExpr, nil)
        early_stream = early_plan.execute(0, ctx)
        first_msg = early_stream.next_message
        first_msg.as(Querious::Columnar::RecordBatch).release
        early_stream.close

        # 3. Concurrent writers (constantly evicting) + concurrent readers (scanning)
        done = Channel(Nil).new(6)
        2.times do |w|
          spawn do
            20.times do |i|
              table.append([make_batch.call((w * 1000 + i * 2).to_i64)])
              Fiber.yield
            end
            done.send(nil)
          end
        end
        4.times do
          spawn do
            20.times do
              p = table.scan(nil, [] of Querious::LogicalExpr, nil)
              s = p.execute(0, ctx)
              s.each_batch do |b|
                b["id"].as(Querious::Columnar::Int64Array).length.should eq(2)
                b["msg"].as(Querious::Columnar::Utf8ViewArray)[0].not_nil!.starts_with?("payload-long-string-").should be_true
                b.release
              end
              Fiber.yield
            end
            done.send(nil)
          end
        end
        6.times { done.receive }
      ensure
        table.close
      end
    end
  end

  it "isolates alert rules, recording rules, silences, getters, and materialized tables per tenant and refuses core signal table names" do
    with_checked_pool do |pool|
      session, batch = make_service_metrics_session(pool, 0.25)
      engine = Querious::Rules::RulesEngine.new(session, pool: pool)
      notified = [] of Querious::Rules::AlertFinding
      engine.on_finding { |f| notified << f }

      begin
        # 1. Core signal table names MUST be refused (case-insensitive)
        ["spans", "logs", "metrics", "datapoints", "series", "resources", "scopes", "SPANS", "Logs"].each do |core_name|
          expect_raises(ArgumentError, /core signal table/) do
            Querious::Rules::RecordingRule.new(
              name: "bad_rule_#{core_name}",
              sql: "SELECT service, error_rate FROM service_health",
              target_table: core_name,
            )
          end
        end

        # 2. Same rule name across tenants MUST NOT overwrite or delete each other!
        alert_a = Querious::Rules::AlertRule.new(
          name: "HighError",
          sql: "SELECT service, error_rate FROM service_health",
          condition: Querious::Rules::AlertCondition.threshold("error_rate", Querious::Rules::ComparisonOp::GreaterThan, 0.10),
          for_duration: Time::Span.zero,
          tenant_id: "tenant-a",
          group_by_columns: ["service"],
        )
        alert_b = Querious::Rules::AlertRule.new(
          name: "HighError",
          sql: "SELECT service, error_rate FROM service_health",
          condition: Querious::Rules::AlertCondition.threshold("error_rate", Querious::Rules::ComparisonOp::GreaterThan, 0.10),
          for_duration: Time::Span.zero,
          tenant_id: "tenant-b",
          group_by_columns: ["service"],
        )
        alert_def = Querious::Rules::AlertRule.new(
          name: "HighError",
          sql: "SELECT service, error_rate FROM service_health",
          condition: Querious::Rules::AlertCondition.threshold("error_rate", Querious::Rules::ComparisonOp::GreaterThan, 0.10),
          for_duration: Time::Span.zero,
          group_by_columns: ["service"],
        )
        engine.add_alert_rule(alert_a)
        engine.add_alert_rule(alert_b)
        engine.add_alert_rule(alert_def)

        engine.alert_rules.size.should eq(3)
        engine.alert_rules(tenant_id: "tenant-a").map(&.tenant_id).should eq(["tenant-a"])
        engine.alert_rules(tenant_id: "tenant-b").map(&.tenant_id).should eq(["tenant-b"])

        # Single-arg remove_alert_rule("HighError") removes ONLY default tenant's rule!
        engine.remove_alert_rule("HighError").should be_true
        engine.alert_rules.size.should eq(2)
        engine.alert_rules(tenant_id: "tenant-a").size.should eq(1)
        engine.alert_rules(tenant_id: "tenant-b").size.should eq(1)

        # 3. Tenant A's Silence MUST NOT silence Tenant B's alerts!
        t0 = Time.utc(2026, 6, 1, 12, 0, 0)
        sil_a = Querious::Rules::Silence.new(
          id: "sil-shared",
          matchers: [Querious::Rules::LabelMatcher.new("service", "checkout")],
          starts_at: t0 - 1.minute,
          ends_at: t0 + 10.minutes,
          tenant_id: "tenant-a",
        )
        engine.add_silence(sil_a)
        engine.silences.size.should eq(1)
        engine.silences(tenant_id: "tenant-a").size.should eq(1)
        engine.silences(tenant_id: "tenant-b").should be_empty

        res_a = engine.evaluate_alert_rule(alert_a, at: t0)
        res_b = engine.evaluate_alert_rule(alert_b, at: t0)

        res_a[0].silenced?.should be_true
        res_b[0].silenced?.should be_false
        notified.size.should eq(1)
        notified[0].tenant_id.should eq("tenant-b")

        # Tenant-filtered alert state getters
        engine.all_alert_states.size.should eq(2)
        engine.all_alert_states(tenant_id: "tenant-a").map(&.tenant_id).should eq(["tenant-a"])
        engine.active_alerts(tenant_id: "tenant-b").map(&.tenant_id).should eq(["tenant-b"])

        # Removing tenant-a rule does NOT affect tenant-b alert rule or state
        engine.remove_alert_rule("HighError", tenant_id: "tenant-a").should be_true
        engine.alert_rules(tenant_id: "tenant-a").should be_empty
        engine.alert_rules(tenant_id: "tenant-b").size.should eq(1)
        engine.active_alerts(tenant_id: "tenant-a").should be_empty
        engine.active_alerts(tenant_id: "tenant-b").size.should eq(1)

        # 4. Recording rules with same name & target_table across tenants are fully isolated!
        rec_a = Querious::Rules::RecordingRule.new(
          name: "err_rollup",
          sql: "SELECT service, error_rate FROM service_health WHERE error_rate > 0.1",
          target_table: "my_rollup",
          tenant_id: "tenant-a",
        )
        rec_b = Querious::Rules::RecordingRule.new(
          name: "err_rollup",
          sql: "SELECT service, error_rate FROM service_health",
          target_table: "my_rollup",
          tenant_id: "tenant-b",
        )
        engine.add_recording_rule(rec_a)
        engine.add_recording_rule(rec_b)
        engine.recording_rules.size.should eq(2)
        engine.recording_rules(tenant_id: "tenant-a").size.should eq(1)
        engine.recording_rules(tenant_id: "tenant-b").size.should eq(1)

        engine.evaluate_recording_rule(rec_a).should eq(1_i64)
        engine.evaluate_recording_rule(rec_b).should eq(2_i64)

        tbl_a = engine.materialized_table("my_rollup", tenant_id: "tenant-a").not_nil!
        tbl_b = engine.materialized_table("my_rollup", tenant_id: "tenant-b").not_nil!
        tbl_a.should_not eq(tbl_b)

        engine.remove_recording_rule("err_rollup", tenant_id: "tenant-a").should be_true
        engine.recording_rules(tenant_id: "tenant-a").should be_empty
        engine.recording_rules(tenant_id: "tenant-b").size.should eq(1)
      ensure
        engine.close
        batch.release
      end
    end
  end
end
