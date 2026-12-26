using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace AuthServer.EntityFrameworkCore.Migrations
{
    /// <inheritdoc />
    public partial class PasswordPolicy : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<int>(
                name: "failed_passwords",
                schema: "auth",
                table: "users",
                type: "integer",
                nullable: false,
                defaultValue: 0);

            migrationBuilder.AddColumn<int>(
                name: "password_min_length",
                schema: "auth",
                table: "tenants",
                type: "integer",
                nullable: false,
                // Existing tenants start where new ones do (ADR-0024). Their users' passwords keep working, whatever their length.
                defaultValue: 15);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "failed_passwords",
                schema: "auth",
                table: "users");

            migrationBuilder.DropColumn(
                name: "password_min_length",
                schema: "auth",
                table: "tenants");
        }
    }
}
