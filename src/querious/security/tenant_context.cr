require "set"

module Querious
  module Security
    # Role-based access control roles for Querious multi-tenant endpoints.
    enum Role : UInt8
      Ingest
      Query
      Admin

      def self.parse?(value : String) : Role?
        case value.strip.downcase
        when "ingest", "write", "writer"
          Ingest
        when "query", "read", "reader"
          Query
        when "admin", "owner", "superuser"
          Admin
        else
          nil
        end
      end
    end

    # Authenticated caller identity and tenant isolation context propagated
    # through OTLP ingestion, HTTP/SQL APIs, PostgreSQL wire sessions, and
    # continuous alerting/recording rules.
    struct TenantContext
      getter tenant_id : String
      getter project_id : String
      getter principal : String
      getter roles : Set(Role)
      getter scopes : Set(String)

      def initialize(
        @tenant_id : String,
        @project_id : String = "default",
        @principal : String = "",
        @roles : Set(Role) = Set(Role).new,
        @scopes : Set(String) = Set(String).new,
      )
        raise ArgumentError.new("tenant_id cannot be empty") if @tenant_id.strip.empty?
      end

      def admin? : Bool
        @roles.includes?(Role::Admin)
      end

      def has_role?(role : Role) : Bool
        @roles.includes?(role) || @roles.includes?(Role::Admin)
      end

      def can_ingest? : Bool
        has_role?(Role::Ingest)
      end

      def can_query? : Bool
        has_role?(Role::Query)
      end

      def has_scope?(scope : String) : Bool
        return true if admin? || @scopes.includes?("*")
        @scopes.includes?(scope)
      end

      def with_tenant(new_tenant_id : String, project_id : String = @project_id) : TenantContext
        TenantContext.new(
          tenant_id: new_tenant_id,
          project_id: project_id,
          principal: @principal,
          roles: @roles.dup,
          scopes: @scopes.dup,
        )
      end
    end
  end
end
