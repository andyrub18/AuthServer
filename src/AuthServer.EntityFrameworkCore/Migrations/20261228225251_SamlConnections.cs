using System;
using System.Collections.Generic;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace AuthServer.EntityFrameworkCore.Migrations
{
    /// <inheritdoc />
    public partial class SamlConnections : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AlterColumn<string>(
                name: "protected_secret",
                schema: "auth",
                table: "connections",
                type: "text",
                nullable: true,
                oldClrType: typeof(string),
                oldType: "text");

            migrationBuilder.AlterColumn<string>(
                name: "client_id",
                schema: "auth",
                table: "connections",
                type: "character varying(200)",
                maxLength: 200,
                nullable: true,
                oldClrType: typeof(string),
                oldType: "character varying(200)",
                oldMaxLength: 200);

            migrationBuilder.AddColumn<List<string>>(
                name: "certificates",
                schema: "auth",
                table: "connections",
                type: "text[]",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "sign_in_url",
                schema: "auth",
                table: "connections",
                type: "character varying(1000)",
                maxLength: 1000,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "subject_attribute",
                schema: "auth",
                table: "connections",
                type: "character varying(200)",
                maxLength: 200,
                nullable: true);

            migrationBuilder.CreateTable(
                name: "answered_requests",
                schema: "auth",
                columns: table => new
                {
                    tenant_id = table.Column<Guid>(type: "uuid", nullable: false),
                    request_id = table.Column<string>(type: "character varying(100)", maxLength: 100, nullable: false),
                    forget_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("pk_answered_requests", x => new { x.tenant_id, x.request_id });
                    table.ForeignKey(
                        name: "fk_answered_requests_tenants_tenant_id",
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
                sql: "CASE WHEN kind = 'Saml'\n    THEN client_id IS NULL AND protected_secret IS NULL\n        AND sign_in_url IS NOT NULL AND certificates IS NOT NULL AND cardinality(certificates) > 0\n    ELSE client_id IS NOT NULL AND protected_secret IS NOT NULL\n        AND sign_in_url IS NULL AND certificates IS NULL AND subject_attribute IS NULL\nEND");

            migrationBuilder.CreateIndex(
                name: "ix_answered_requests_tenant_id_forget_at",
                schema: "auth",
                table: "answered_requests",
                columns: new[] { "tenant_id", "forget_at" });

            migrationBuilder.EnableTenantRls("answered_requests");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "answered_requests",
                schema: "auth");

            migrationBuilder.DropCheckConstraint(
                name: "ck_connections_kind_settings",
                schema: "auth",
                table: "connections");

            migrationBuilder.DropColumn(
                name: "certificates",
                schema: "auth",
                table: "connections");

            migrationBuilder.DropColumn(
                name: "sign_in_url",
                schema: "auth",
                table: "connections");

            migrationBuilder.DropColumn(
                name: "subject_attribute",
                schema: "auth",
                table: "connections");

            migrationBuilder.AlterColumn<string>(
                name: "protected_secret",
                schema: "auth",
                table: "connections",
                type: "text",
                nullable: false,
                defaultValue: "",
                oldClrType: typeof(string),
                oldType: "text",
                oldNullable: true);

            migrationBuilder.AlterColumn<string>(
                name: "client_id",
                schema: "auth",
                table: "connections",
                type: "character varying(200)",
                maxLength: 200,
                nullable: false,
                defaultValue: "",
                oldClrType: typeof(string),
                oldType: "character varying(200)",
                oldMaxLength: 200,
                oldNullable: true);
        }
    }
}
