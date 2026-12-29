using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace AuthServer.EntityFrameworkCore.Migrations
{
    /// <inheritdoc />
    public partial class LdapConnections : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropCheckConstraint(
                name: "ck_connections_kind_settings",
                schema: "auth",
                table: "connections");

            migrationBuilder.AlterColumn<string>(
                name: "issuer",
                schema: "auth",
                table: "connections",
                type: "character varying(300)",
                maxLength: 300,
                nullable: true,
                oldClrType: typeof(string),
                oldType: "character varying(300)",
                oldMaxLength: 300);

            migrationBuilder.AddColumn<string>(
                name: "base_dn",
                schema: "auth",
                table: "connections",
                type: "character varying(500)",
                maxLength: 500,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "directory_type",
                schema: "auth",
                table: "connections",
                type: "character varying(20)",
                maxLength: 20,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "host",
                schema: "auth",
                table: "connections",
                type: "character varying(253)",
                maxLength: 253,
                nullable: true);

            migrationBuilder.AddColumn<int>(
                name: "max_wrong_passwords",
                schema: "auth",
                table: "connections",
                type: "integer",
                nullable: true);

            migrationBuilder.AddColumn<int>(
                name: "port",
                schema: "auth",
                table: "connections",
                type: "integer",
                nullable: true);

            migrationBuilder.CreateTable(
                name: "directory_attempts",
                schema: "auth",
                columns: table => new
                {
                    tenant_id = table.Column<Guid>(type: "uuid", nullable: false),
                    connection_id = table.Column<Guid>(type: "uuid", nullable: false),
                    subject = table.Column<string>(type: "character varying(255)", maxLength: 255, nullable: false),
                    count = table.Column<int>(type: "integer", nullable: false),
                    last_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("pk_directory_attempts", x => new { x.tenant_id, x.connection_id, x.subject });
                    table.ForeignKey(
                        name: "fk_directory_attempts_connections_connection_id",
                        column: x => x.connection_id,
                        principalSchema: "auth",
                        principalTable: "connections",
                        principalColumn: "id",
                        onDelete: ReferentialAction.Cascade);
                    table.ForeignKey(
                        name: "fk_directory_attempts_tenants_tenant_id",
                        column: x => x.tenant_id,
                        principalSchema: "auth",
                        principalTable: "tenants",
                        principalColumn: "id",
                        onDelete: ReferentialAction.Restrict);
                });

            migrationBuilder.AddCheckConstraint(
                name: "ck_connections_kind_settings",
                schema: "auth",
                table: "connections",
                sql: "CASE kind\n    WHEN 'Saml' THEN issuer IS NOT NULL AND client_id IS NULL AND protected_secret IS NULL\n        AND sign_in_url IS NOT NULL AND certificates IS NOT NULL AND cardinality(certificates) > 0\n        AND num_nonnulls(host, port, base_dn, directory_type, max_wrong_passwords) = 0\n    WHEN 'Ldap' THEN issuer IS NULL AND client_id IS NOT NULL AND protected_secret IS NOT NULL\n        AND sign_in_url IS NULL AND subject_attribute IS NULL AND (certificates IS NULL OR cardinality(certificates) > 0)\n        AND num_nulls(host, port, base_dn, directory_type, max_wrong_passwords) = 0 AND NOT trusts_second_factor\n    ELSE issuer IS NOT NULL AND client_id IS NOT NULL AND protected_secret IS NOT NULL\n        AND sign_in_url IS NULL AND certificates IS NULL AND subject_attribute IS NULL\n        AND num_nonnulls(host, port, base_dn, directory_type, max_wrong_passwords) = 0\nEND");

            migrationBuilder.CreateIndex(
                name: "ix_directory_attempts_connection_id",
                schema: "auth",
                table: "directory_attempts",
                column: "connection_id");

            migrationBuilder.CreateIndex(
                name: "ix_directory_attempts_tenant_id_last_at",
                schema: "auth",
                table: "directory_attempts",
                columns: new[] { "tenant_id", "last_at" });

            migrationBuilder.EnableTenantRls("directory_attempts");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "directory_attempts",
                schema: "auth");

            migrationBuilder.DropCheckConstraint(
                name: "ck_connections_kind_settings",
                schema: "auth",
                table: "connections");

            migrationBuilder.DropColumn(
                name: "base_dn",
                schema: "auth",
                table: "connections");

            migrationBuilder.DropColumn(
                name: "directory_type",
                schema: "auth",
                table: "connections");

            migrationBuilder.DropColumn(
                name: "host",
                schema: "auth",
                table: "connections");

            migrationBuilder.DropColumn(
                name: "max_wrong_passwords",
                schema: "auth",
                table: "connections");

            migrationBuilder.DropColumn(
                name: "port",
                schema: "auth",
                table: "connections");

            migrationBuilder.AlterColumn<string>(
                name: "issuer",
                schema: "auth",
                table: "connections",
                type: "character varying(300)",
                maxLength: 300,
                nullable: false,
                defaultValue: "",
                oldClrType: typeof(string),
                oldType: "character varying(300)",
                oldMaxLength: 300,
                oldNullable: true);

            migrationBuilder.AddCheckConstraint(
                name: "ck_connections_kind_settings",
                schema: "auth",
                table: "connections",
                sql: "CASE WHEN kind = 'Saml'\n    THEN client_id IS NULL AND protected_secret IS NULL\n        AND sign_in_url IS NOT NULL AND certificates IS NOT NULL AND cardinality(certificates) > 0\n    ELSE client_id IS NOT NULL AND protected_secret IS NOT NULL\n        AND sign_in_url IS NULL AND certificates IS NULL AND subject_attribute IS NULL\nEND");
        }
    }
}
