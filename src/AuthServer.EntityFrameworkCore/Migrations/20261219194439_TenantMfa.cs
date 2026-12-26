using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace AuthServer.EntityFrameworkCore.Migrations
{
    /// <inheritdoc />
    public partial class TenantMfa : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "mfa",
                schema: "auth",
                table: "tenants",
                type: "character varying(20)",
                maxLength: 20,
                nullable: false,
                // Existing tenants keep what they had: each user chooses (ADR-0021).
                defaultValue: "Optional");
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "mfa",
                schema: "auth",
                table: "tenants");
        }
    }
}
