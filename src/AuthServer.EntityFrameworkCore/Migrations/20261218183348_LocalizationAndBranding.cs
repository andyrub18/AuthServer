using System;
using System.Collections.Generic;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace AuthServer.EntityFrameworkCore.Migrations
{
    /// <inheritdoc />
    public partial class LocalizationAndBranding : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "accent_color",
                schema: "auth",
                table: "tenants",
                type: "text",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "default_language",
                schema: "auth",
                table: "tenants",
                type: "text",
                nullable: false,
                defaultValue: "en");

            migrationBuilder.AddColumn<string>(
                name: "email_sender_name",
                schema: "auth",
                table: "tenants",
                type: "text",
                nullable: true);

            migrationBuilder.AddColumn<List<string>>(
                name: "languages",
                schema: "auth",
                table: "tenants",
                type: "text[]",
                nullable: false,
                defaultValueSql: "'{en}'::text[]");

            migrationBuilder.CreateTable(
                name: "email_templates",
                schema: "auth",
                columns: table => new
                {
                    id = table.Column<Guid>(type: "uuid", nullable: false),
                    tenant_id = table.Column<Guid>(type: "uuid", nullable: false),
                    message = table.Column<string>(type: "character varying(40)", maxLength: 40, nullable: false),
                    language = table.Column<string>(type: "character varying(35)", maxLength: 35, nullable: false),
                    subject = table.Column<string>(type: "character varying(200)", maxLength: 200, nullable: false),
                    body = table.Column<string>(type: "character varying(5000)", maxLength: 5000, nullable: false),
                    updated_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("pk_email_templates", x => x.id);
                    table.ForeignKey(
                        name: "fk_email_templates_tenants_tenant_id",
                        column: x => x.tenant_id,
                        principalSchema: "auth",
                        principalTable: "tenants",
                        principalColumn: "id",
                        onDelete: ReferentialAction.Restrict);
                });

            migrationBuilder.CreateTable(
                name: "tenant_logos",
                schema: "auth",
                columns: table => new
                {
                    id = table.Column<Guid>(type: "uuid", nullable: false),
                    tenant_id = table.Column<Guid>(type: "uuid", nullable: false),
                    content_type = table.Column<string>(type: "character varying(20)", maxLength: 20, nullable: false),
                    content = table.Column<byte[]>(type: "bytea", nullable: false),
                    content_hash = table.Column<string>(type: "character varying(64)", maxLength: 64, nullable: false),
                    updated_at = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
                },
                constraints: table =>
                {
                    table.PrimaryKey("pk_tenant_logos", x => x.id);
                    table.ForeignKey(
                        name: "fk_tenant_logos_tenants_tenant_id",
                        column: x => x.tenant_id,
                        principalSchema: "auth",
                        principalTable: "tenants",
                        principalColumn: "id",
                        onDelete: ReferentialAction.Restrict);
                });

            migrationBuilder.CreateIndex(
                name: "ix_email_templates_tenant_id_message_language",
                schema: "auth",
                table: "email_templates",
                columns: new[] { "tenant_id", "message", "language" },
                unique: true);

            migrationBuilder.CreateIndex(
                name: "ix_tenant_logos_tenant_id",
                schema: "auth",
                table: "tenant_logos",
                column: "tenant_id",
                unique: true);

            migrationBuilder.EnableTenantRls("tenant_logos");
            migrationBuilder.EnableTenantRls("email_templates");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropTable(
                name: "email_templates",
                schema: "auth");

            migrationBuilder.DropTable(
                name: "tenant_logos",
                schema: "auth");

            migrationBuilder.DropColumn(
                name: "accent_color",
                schema: "auth",
                table: "tenants");

            migrationBuilder.DropColumn(
                name: "default_language",
                schema: "auth",
                table: "tenants");

            migrationBuilder.DropColumn(
                name: "email_sender_name",
                schema: "auth",
                table: "tenants");

            migrationBuilder.DropColumn(
                name: "languages",
                schema: "auth",
                table: "tenants");
        }
    }
}
