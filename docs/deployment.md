# Deployment

The relay (`relay/`) and the web page (`web/`) each build into a small container image.

| Workflow | Runs on | Does |
|---|---|---|
| [`ci.yml`](../.github/workflows/ci.yml) | pull requests, pushes to other branches | all tests |
| [`release.yml`](../.github/workflows/release.yml) | pushes to `main`, manual | the same tests on that exact commit, then publishes `ghcr.io/<owner>/<repo>/relay` and `ghcr.io/<owner>/<repo>/web` (`sha-<commit>`, `latest`), then optionally deploys |

Nothing is published unless every check passes. The deploy job only runs when the repository variable
`AZURE_CLIENT_ID` is set, so forks just publish the images.

## Optional: deploy to Azure App Service

The deploy job signs in with OpenID Connect (no stored secrets) and points each web app at the exact
`sha-<commit>` image it just published, relay first. Both apps deploy in one job.

Azure side:

1. Create two Linux web apps that run the published images, with `WEBSITES_PORT=8080`. The relay's
   settings are in [relay/README.md](../relay/README.md), the page's in [web/README.md](../web/README.md).
2. Create a Microsoft Entra app registration with a federated credential for GitHub Actions, entity type
   **Environment**, environment `production`, for your repository.
3. Grant that app registration the **Website Contributor** role on the two web apps only.

GitHub side, under repository variables (they are identifiers, not secrets):

| Variable | Value |
| --- | --- |
| `AZURE_CLIENT_ID` | app registration's client ID |
| `AZURE_TENANT_ID` | directory (tenant) ID |
| `AZURE_SUBSCRIPTION_ID` | subscription ID |
| `AZURE_RELAY_WEBAPP_NAME` | the relay's web app name (empty: skip it) |
| `AZURE_WEB_WEBAPP_NAME` | the page's web app name (empty: skip it) |

Recommended: add required reviewers to the `production` environment so each deploy waits for approval.

The GHCR packages must be public, or the web apps need registry credentials, to pull the images.
