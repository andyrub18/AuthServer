using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace AuthServer.EntityFrameworkCore.Migrations
{
    /// <inheritdoc />
    public partial class AddEmailChangeLinks : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "new_email",
                schema: "auth",
                table: "action_tokens",
                type: "text",
                nullable: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "new_email",
                schema: "auth",
                table: "action_tokens");
        }
    }
}
