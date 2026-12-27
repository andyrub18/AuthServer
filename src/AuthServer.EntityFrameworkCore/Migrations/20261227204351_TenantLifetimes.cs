using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace AuthServer.EntityFrameworkCore.Migrations
{
    /// <inheritdoc />
    public partial class TenantLifetimes : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "expires_at",
                schema: "auth",
                table: "sessions");

            migrationBuilder.AddColumn<TimeSpan>(
                name: "access_token_lifetime",
                schema: "auth",
                table: "tenants",
                type: "interval",
                nullable: true);

            migrationBuilder.AddColumn<TimeSpan>(
                name: "refresh_token_idle",
                schema: "auth",
                table: "tenants",
                type: "interval",
                nullable: true);

            migrationBuilder.AddColumn<TimeSpan>(
                name: "refresh_token_max",
                schema: "auth",
                table: "tenants",
                type: "interval",
                nullable: true);

            migrationBuilder.AddColumn<TimeSpan>(
                name: "session_idle",
                schema: "auth",
                table: "tenants",
                type: "interval",
                nullable: true);

            migrationBuilder.AddColumn<TimeSpan>(
                name: "session_max",
                schema: "auth",
                table: "tenants",
                type: "interval",
                nullable: true);
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropColumn(
                name: "access_token_lifetime",
                schema: "auth",
                table: "tenants");

            migrationBuilder.DropColumn(
                name: "refresh_token_idle",
                schema: "auth",
                table: "tenants");

            migrationBuilder.DropColumn(
                name: "refresh_token_max",
                schema: "auth",
                table: "tenants");

            migrationBuilder.DropColumn(
                name: "session_idle",
                schema: "auth",
                table: "tenants");

            migrationBuilder.DropColumn(
                name: "session_max",
                schema: "auth",
                table: "tenants");

            migrationBuilder.AddColumn<DateTimeOffset>(
                name: "expires_at",
                schema: "auth",
                table: "sessions",
                type: "timestamp with time zone",
                nullable: false,
                defaultValue: new DateTimeOffset(new DateTime(1, 1, 1, 0, 0, 0, 0, DateTimeKind.Unspecified), new TimeSpan(0, 0, 0, 0, 0)));
        }
    }
}
