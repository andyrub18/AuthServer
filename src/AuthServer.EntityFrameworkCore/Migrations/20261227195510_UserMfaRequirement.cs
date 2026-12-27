using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace AuthServer.EntityFrameworkCore.Migrations
{
    /// <inheritdoc />
    public partial class UserMfaRequirement : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<bool>(
                name: "mfa_required",
                schema: "auth",
                table: "users",
                type: "boolean",
                nullable: false,
                defaultValue: false);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "mfa_required",
                schema: "auth",
                table: "users");
        }
    }
}
