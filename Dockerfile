# syntax=docker/dockerfile:1
# The standalone server as a container image (ADR-0009): docker build --tag authserver .
# It runs as a non-root user, holds no secret, and is configured by environment variables (README.md, "Run it in a container").
# Base images are pinned by digest; a pull request updates them.

FROM mcr.microsoft.com/dotnet/sdk:10.0@sha256:8e275ae10c1e25bad09a33afd15ae38a96fb8c7b7183b3a158a35d58e4dd46da AS build
WORKDIR /source

# The packages first, from the project files alone: a change to the code reuses this layer.
COPY global.json Directory.Build.props Directory.Packages.props .editorconfig ./
COPY src/AuthServer.Core/AuthServer.Core.csproj src/AuthServer.Core/
COPY src/AuthServer.EntityFrameworkCore/AuthServer.EntityFrameworkCore.csproj src/AuthServer.EntityFrameworkCore/
COPY src/AuthServer.AspNetCore/AuthServer.AspNetCore.csproj src/AuthServer.AspNetCore/
COPY src/AuthServer.Host/AuthServer.Host.csproj src/AuthServer.Host/
RUN dotnet restore src/AuthServer.Host/AuthServer.Host.csproj

COPY src/ src/
RUN dotnet publish src/AuthServer.Host/AuthServer.Host.csproj --configuration Release --no-restore --output /app

# Chiseled: no shell and no package manager. "extra" adds ICU, for the languages pages and emails will speak.
FROM mcr.microsoft.com/dotnet/aspnet:10.0-noble-chiseled-extra@sha256:ec3eec864c197dc642d95cb0c5439cf4c8b8b2d12a1de3d93438580f3dace63e
LABEL org.opencontainers.image.title="AuthServer" \
      org.opencontainers.image.description="A multi-tenant OpenID Connect identity provider" \
      org.opencontainers.image.licenses="Apache-2.0"
WORKDIR /app
COPY --from=build /app .
# What the licenses of the packages in it ask to come along (ADR-0034).
COPY THIRD-PARTY-NOTICES.txt .
USER $APP_UID

# 8080: HTTP, for a TLS proxy in front (ForwardedHeaders:KnownProxies). 8443: HTTPS, once ASPNETCORE_HTTPS_PORTS=8443 and a
# certificate (Kestrel__Certificates__Default__Path) are given. No HEALTHCHECK: there's no shell to run one; probe /health/ready.
EXPOSE 8080 8443
ENTRYPOINT ["dotnet", "AuthServer.Host.dll"]
