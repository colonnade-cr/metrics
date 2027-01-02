require "set"

module QueryFlow
  # Multi-tenant RBAC roles and caller identity context.
  module Security
    # Role-based access control roles for QueryFlow multi-tenant endpoints.
    #
    # ```
    # role = QueryFlow::Security::Role.parse?("writer") # => QueryFlow::Security::Role::Ingest
    # ```
    enum Role : UInt8
      # Permission to write/ingest telemetry data.
      Ingest
      # Permission to read/query telemetry data.
      Query
      # Full administrative privileges, including cross-tenant operations.
      Admin

      # Parses a role name or common alias (`"ingest"`/`"write"`/`"writer"`,
      # `"query"`/`"read"`/`"reader"`, `"admin"`/`"owner"`/`"superuser"`)
      # case-insensitively, returning `nil` if unrecognized.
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
    #
    # ```
    # ctx = QueryFlow::Security::TenantContext.new(
    #   tenant_id: "acme",
    #   principal: "svc-ingest",
    #   roles: Set{QueryFlow::Security::Role::Ingest, QueryFlow::Security::Role::Query},
    # )
    # ctx.can_ingest? # => true
    # ctx.admin?      # => false
    # ```
    struct TenantContext
      # Effective tenant identifier isolating data access.
      getter tenant_id : String
      # Project identifier within the tenant (defaults to `"default"`).
      getter project_id : String
      # Authenticated principal identifier (for example, JWT `sub` or API key ID).
      getter principal : String
      # RBAC roles granted to the caller.
      getter roles : Set(Role)
      # Fine-grained permission scopes granted to the caller.
      getter scopes : Set(String)

      # Creates a `TenantContext` for `tenant_id`.
      # Raises `ArgumentError` if `tenant_id` is blank.
      def initialize(
        @tenant_id : String,
        @project_id : String = "default",
        @principal : String = "",
        @roles : Set(Role) = Set(Role).new,
        @scopes : Set(String) = Set(String).new,
      )
        raise ArgumentError.new("tenant_id cannot be empty") if @tenant_id.blank?
      end

      # Returns `true` if the caller holds `Role::Admin`.
      def admin? : Bool
        @roles.includes?(Role::Admin)
      end

      # Returns `true` if the caller holds `role` or `Role::Admin`.
      def has_role?(role : Role) : Bool
        @roles.includes?(role) || @roles.includes?(Role::Admin)
      end

      # Returns `true` if the caller is permitted to ingest data (`Role::Ingest` or `Role::Admin`).
      def can_ingest? : Bool
        has_role?(Role::Ingest)
      end

      # Returns `true` if the caller is permitted to run queries (`Role::Query` or `Role::Admin`).
      def can_query? : Bool
        has_role?(Role::Query)
      end

      # Returns `true` if the caller holds `scope`, the wildcard `"*"` scope, or `Role::Admin`.
      def has_scope?(scope : String) : Bool
        return true if admin? || @scopes.includes?("*")
        @scopes.includes?(scope)
      end

      # Returns a copy of this context scoped to `new_tenant_id` and `project_id`,
      # preserving the principal, roles, and scopes.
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
