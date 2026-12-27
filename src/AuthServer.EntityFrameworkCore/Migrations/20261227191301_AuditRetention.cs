using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace AuthServer.EntityFrameworkCore.Migrations
{
    /// <inheritdoc />
    public partial class AuditRetention : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            // The one way to delete an event (ADR-0006): the retention sweep names its cutoff for its own transaction, and only older
            // events go. The setting is RowLevelSecurity.AuditSweepSetting. Two IFs: a TRUNCATE has no OLD row to read.
            migrationBuilder.Sql("""
                CREATE OR REPLACE FUNCTION auth.audit_events_refuse_change() RETURNS trigger LANGUAGE plpgsql AS $$
                BEGIN
                    IF TG_OP = 'DELETE' THEN
                        IF OLD.occurred_at < NULLIF(current_setting('authserver.audit_sweep_before', true), '')::timestamptz THEN
                            RETURN OLD;
                        END IF;
                    END IF;
                    RAISE EXCEPTION 'auth.audit_events is append-only: % refused', TG_OP USING ERRCODE = 'insufficient_privilege';
                END;
                $$;
                """);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.Sql("""
                CREATE OR REPLACE FUNCTION auth.audit_events_refuse_change() RETURNS trigger LANGUAGE plpgsql AS $$
                BEGIN
                    RAISE EXCEPTION 'auth.audit_events is append-only: % refused', TG_OP USING ERRCODE = 'insufficient_privilege';
                END;
                $$;
                """);
        }
    }
}
