using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace AuthServer.EntityFrameworkCore.Migrations
{
    /// <inheritdoc />
    public partial class AdminApiAndInvitations : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<DateTimeOffset>(
                name: "disabled_at",
                schema: "auth",
                table: "users",
                type: "timestamp with time zone",
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "language",
                schema: "auth",
                table: "users",
                type: "character varying(35)",
                maxLength: 35,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "client_id",
                schema: "auth",
                table: "action_tokens",
                type: "character varying(100)",
                maxLength: 100,
                nullable: true);

            migrationBuilder.AddColumn<string>(
                name: "redirect_uri",
                schema: "auth",
                table: "action_tokens",
                type: "text",
                nullable: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "disabled_at",
                schema: "auth",
                table: "users");

            migrationBuilder.DropColumn(
                name: "language",
                schema: "auth",
                table: "users");

            migrationBuilder.DropColumn(
                name: "client_id",
                schema: "auth",
                table: "action_tokens");

            migrationBuilder.DropColumn(
                name: "redirect_uri",
                schema: "auth",
                table: "action_tokens");
        }
    }
}
