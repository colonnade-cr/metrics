require "./spec_helper"

describe "QueryFlow::Metrics scoped execution" do
  it "auto-releases batches in execute_with_metrics and explain_analyze blocks" do
    pool = Arrow::MemoryPool.new
    session = QueryFlow::Session.new(QueryFlow::RuntimeEnv.new(memory_pool: pool))
    registry = session.register_system_schema

    rows = registry.execute_with_metrics(session, "SELECT 1 AS a") do |batches, tree, record|
      tree.should_not be_empty
      record.output_rows.should eq(1_i64)
      batches.sum(&.row_count)
    end
    rows.should eq(1)
    pool.used_bytes.should eq(0)

    rows2 = session.explain_analyze("SELECT 2 AS b") do |batches, tree|
      tree.should_not be_empty
      batches.sum(&.row_count)
    end
    rows2.should eq(1)
    pool.used_bytes.should eq(0)
  end
end
