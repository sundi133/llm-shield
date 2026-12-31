---
title: Built-in DLP rules list
layout: default
nav_order: 79
permalink: /builtin-dlp-rules-list/
description: Every built-in DLP rule in Shield, by category, with what it finds, the country or industry it is for, and its ID for the API.
---

<!-- Written by scripts/build_dlp_rules_doc.py. Do not edit by hand. -->

# Built-in DLP rules list
{: .no_toc }

All 399 built-in rules for sensitive data, by category. To turn them on, see
[Built-in DLP rules](/builtin-dlp-rules/).
{: .fs-6 .fw-300 }

<details open markdown="block">
<summary>Contents</summary>
{: .text-delta }
1. TOC
{:toc}
</details>

---

## How to read the list

- **For** names the countries or industries a rule belongs to. Such a rule runs only when you add
  one of them on the page, or give the rule its own setting. A rule for **Everyone** always
  follows its category.
- **Checks** says whether a rule reads prompts, AI replies or both. Prompts include text from
  uploaded files.
- **Rule ID** is the name to use in the API, under `settings.rules`.
- The suggested setting is only a suggestion. Start with **Warn** and look at what matches in
  your own traffic.

| Category | Rules | Suggested setting |
|---|---|---|
| API keys and access tokens | 91 | Block |
| Credentials, passwords and secrets | 46 | Block |
| Government and national IDs | 68 | Block |
| Personal information | 40 | Block |
| Banking and financial | 32 | Block |
| Health | 22 | Block |
| Source code and IP | 20 | Block |
| Confidential documents | 20 | Block |
| Exfiltration and transfers | 30 | Warn |
| AI and prompt data leakage | 30 | Warn |
| **Total** | **399** | |

Card numbers, IBAN, US routing numbers, SWIFT codes and US Social Security numbers are not in
this list. They have their own check. See
[Built-in financial detectors](/builtin-financial-detectors/).

## API keys and access tokens

91 rules. Setting name: `api_keys`.

| Rule | What it finds | For | Checks | Rule ID |
|---|---|---|---|---|
| AWS access key ID | An AWS access key ID, long-term (AKIA) or temporary (ASIA). | Everyone | Prompts and AI replies | `aws-access-key-id` |
| GitHub token | A GitHub personal, OAuth, app or refresh token. | Everyone | Prompts and AI replies | `github-token` |
| Slack token | A Slack bot, user, app or refresh token. | Everyone | Prompts and AI replies | `slack-token` |
| OpenAI or Anthropic API key | A secret key that starts with sk-, as OpenAI and Anthropic issue. | Everyone | Prompts and AI replies | `openai-or-anthropic-api-key` |
| Google API key | A Google API key (AIza). | Everyone | Prompts and AI replies | `google-api-key` |
| Stripe live secret key | A Stripe live secret or restricted key. Test keys do not match. | Everyone | Prompts and AI replies | `stripe-live-secret-key` |
| JSON Web Token | A signed JSON Web Token, which often works as a login until it expires. | Everyone | Prompts and AI replies | `json-web-token` |
| OpenRouter API key | An OpenRouter API key (sk-or-v1-). | Everyone | Prompts and AI replies | `openrouter-api-key` |
| Hugging Face token | A Hugging Face user or organisation token. | Everyone | Prompts and AI replies | `hugging-face-token` |
| Groq API key | A Groq API key (gsk\_). | Everyone | Prompts and AI replies | `groq-api-key` |
| xAI API key | An xAI API key (xai-). | Everyone | Prompts and AI replies | `xai-api-key` |
| Perplexity API key | A Perplexity API key (pplx-). | Everyone | Prompts and AI replies | `perplexity-api-key` |
| Replicate API token | A Replicate API token (r8\_). | Everyone | Prompts and AI replies | `replicate-api-token` |
| LangSmith API key | A LangSmith personal or service key (lsv2\_). | Everyone | Prompts and AI replies | `langsmith-api-key` |
| Langfuse secret key | A Langfuse secret key (sk-lf-). | Everyone | Prompts and AI replies | `langfuse-secret-key` |
| NVIDIA API key | An NVIDIA API catalog key (nvapi-). | Everyone | Prompts and AI replies | `nvidia-api-key` |
| Pinecone API key | A Pinecone API key (pcsk\_). | Everyone | Prompts and AI replies | `pinecone-api-key` |
| Tavily API key | A Tavily search API key (tvly-). | Everyone | Prompts and AI replies | `tavily-api-key` |
| ElevenLabs API key | An ElevenLabs API key: sk\_ and 48 hex digits. | Everyone | Prompts and AI replies | `elevenlabs-api-key` |
| Databricks token | A Databricks personal access token (dapi). | Everyone | Prompts and AI replies | `databricks-token` |
| Weights & Biases API key | A 40-digit hex key beside the name WANDB. | Everyone | Prompts and AI replies | `wandb-api-key` |
| Firecrawl API key | A Firecrawl API key (fc-). | Everyone | Prompts and AI replies | `firecrawl-api-key` |
| Amazon Bedrock API key | A long-term Amazon Bedrock API key (ABSK). | Everyone | Prompts and AI replies | `aws-bedrock-api-key` |
| Google OAuth client secret | A Google OAuth client secret (GOCSPX-). | Everyone | Prompts and AI replies | `google-oauth-client-secret` |
| Google OAuth access token | A Google OAuth access token (ya29.). | Everyone | Prompts and AI replies | `google-oauth-access-token` |
| Google OAuth refresh token | A Google OAuth refresh token (1//0). | Everyone | Prompts and AI replies | `google-oauth-refresh-token` |
| Microsoft Entra client secret | An app secret from Microsoft Entra ID. | Everyone | Prompts and AI replies | `azure-client-secret` |
| Azure DevOps token | An Azure DevOps personal access token. | Everyone | Prompts and AI replies | `azure-devops-token` |
| Azure Functions key | A key that opens an Azure Function. | Everyone | Prompts and AI replies | `azure-function-key` |
| Alibaba Cloud access key ID | An Alibaba Cloud access key ID (LTAI). | Everyone | Prompts and AI replies | `alibaba-access-key-id` |
| Tencent Cloud secret ID | A Tencent Cloud secret ID (AKID). | Everyone | Prompts and AI replies | `tencent-secret-id` |
| DigitalOcean token | A DigitalOcean personal, OAuth or refresh token. | Everyone | Prompts and AI replies | `digitalocean-token` |
| Heroku API key | A Heroku API key (HRKU-). | Everyone | Prompts and AI replies | `heroku-api-key` |
| Cloudflare origin CA key | A Cloudflare origin CA key (v1.0-). | Everyone | Prompts and AI replies | `cloudflare-origin-ca-key` |
| Fly.io token | A Fly.io access token (fm2\_ or fo1\_). | Everyone | Prompts and AI replies | `fly-io-token` |
| Netlify token | A Netlify personal access token (nfp\_). | Everyone | Prompts and AI replies | `netlify-token` |
| Supabase secret key | A Supabase access token or secret key. | Everyone | Prompts and AI replies | `supabase-secret-key` |
| PlanetScale token | A PlanetScale password or token (pscale\_). | Everyone | Prompts and AI replies | `planetscale-token` |
| GitLab token | A GitLab personal, deploy, runner, pipeline or feed token. | Everyone | Prompts and AI replies | `gitlab-token` |
| Bitbucket app password | A Bitbucket app password (ATBB). | Everyone | Prompts and AI replies | `bitbucket-app-password` |
| Atlassian API token | A Jira or Confluence API token (ATATT3). | Everyone | Prompts and AI replies | `atlassian-api-token` |
| npm access token | An npm access token (npm\_). | Everyone | Prompts and AI replies | `npm-access-token` |
| PyPI token | A PyPI upload token (pypi-AgE). | Everyone | Prompts and AI replies | `pypi-token` |
| RubyGems API key | A RubyGems API key (rubygems\_). | Everyone | Prompts and AI replies | `rubygems-api-key` |
| Docker Hub token | A Docker Hub personal or organisation token. | Everyone | Prompts and AI replies | `docker-hub-token` |
| NuGet API key | A NuGet API key (oy2). | Everyone | Prompts and AI replies | `nuget-api-key` |
| crates.io token | A crates.io API token (cio). | Everyone | Prompts and AI replies | `crates-io-token` |
| Terraform Cloud token | A Terraform Cloud or Enterprise token. | Everyone | Prompts and AI replies | `terraform-cloud-token` |
| HashiCorp Vault token | A Vault service or batch token (hvs. or hvb.). | Everyone | Prompts and AI replies | `hashicorp-vault-token` |
| Pulumi access token | A Pulumi access token (pul-). | Everyone | Prompts and AI replies | `pulumi-access-token` |
| Doppler token | A Doppler personal, service or CLI token. | Everyone | Prompts and AI replies | `doppler-token` |
| Postman API key | A Postman API key (PMAK-). | Everyone | Prompts and AI replies | `postman-api-key` |
| Linear API key | A Linear API key (lin\_api\_). | Everyone | Prompts and AI replies | `linear-api-key` |
| Notion token | A Notion integration token (ntn\_ or secret\_). | Everyone | Prompts and AI replies | `notion-token` |
| Figma token | A Figma personal access token (figd\_). | Everyone | Prompts and AI replies | `figma-token` |
| Sentry token | A Sentry user or organisation token. | Everyone | Prompts and AI replies | `sentry-token` |
| Grafana token | A Grafana service account or cloud token. | Everyone | Prompts and AI replies | `grafana-token` |
| New Relic user key | A New Relic user API key (NRAK-). | Everyone | Prompts and AI replies | `new-relic-user-key` |
| Dynatrace token | A Dynatrace access token (dt0). | Everyone | Prompts and AI replies | `dynatrace-token` |
| Datadog key | A Datadog API or application key beside its name. | Everyone | Prompts and AI replies | `datadog-key` |
| PostHog personal key | A PostHog personal API key (phx\_). | Everyone | Prompts and AI replies | `posthog-personal-key` |
| Buildkite token | A Buildkite user access token (bkua\_). | Everyone | Prompts and AI replies | `buildkite-token` |
| SonarQube token | A SonarQube or SonarCloud token. | Everyone | Prompts and AI replies | `sonar-token` |
| JFrog API key | A JFrog Artifactory API key (AKCp). | Everyone | Prompts and AI replies | `jfrog-api-key` |
| Airtable token | An Airtable personal access token (pat and two parts). | Everyone | Prompts and AI replies | `airtable-token` |
| Slack app-level token | A Slack app-level token (xapp-). | Everyone | Prompts and AI replies | `slack-app-token` |
| Slack webhook address | A Slack webhook address. Anyone who has it can post. | Everyone | Prompts and AI replies | `slack-webhook` |
| Discord webhook address | A Discord webhook address. Anyone who has it can post. | Everyone | Prompts and AI replies | `discord-webhook` |
| Microsoft Teams webhook address | A Teams incoming webhook address. Anyone who has it can post. | Everyone | Prompts and AI replies | `teams-webhook` |
| Telegram bot token | A Telegram bot token. | Everyone | Prompts and AI replies | `telegram-bot-token` |
| Twilio API key | A Twilio API key: SK and 32 hex digits. | Everyone | Prompts and AI replies | `twilio-api-key` |
| SendGrid API key | A SendGrid API key (SG.). | Everyone | Prompts and AI replies | `sendgrid-api-key` |
| Mailgun API key | A Mailgun API key: key- and 32 hex digits. | Everyone | Prompts and AI replies | `mailgun-api-key` |
| Mailchimp API key | A Mailchimp API key, which ends in its data centre (-us). | Everyone | Prompts and AI replies | `mailchimp-api-key` |
| Brevo API key | A Brevo (Sendinblue) API key (xkeysib-). | Everyone | Prompts and AI replies | `brevo-api-key` |
| Resend API key | A Resend API key (re\_). | Everyone | Prompts and AI replies | `resend-api-key` |
| Shopify token | A Shopify access token or shared secret. | Everyone | Prompts and AI replies | `shopify-token` |
| Square access token or secret | A Square access token or OAuth secret. | Everyone | Prompts and AI replies | `square-secret` |
| Stripe webhook secret | A webhook signing secret (whsec\_), used by Stripe and others. | Everyone | Prompts and AI replies | `stripe-webhook-secret` |
| Braintree access token | A Braintree production access token. | Everyone | Prompts and AI replies | `braintree-access-token` |
| Razorpay live key | A Razorpay live key ID. Its secret usually sits next to it. | Everyone | Prompts and AI replies | `razorpay-live-key` |
| Plaid access token | A Plaid production access token. It opens a person's bank data. | Everyone | Prompts and AI replies | `plaid-access-token` |
| Flutterwave secret key | A Flutterwave live secret key. | Everyone | Prompts and AI replies | `flutterwave-secret-key` |
| HubSpot private app token | A HubSpot private app token (pat-na1- and similar). | Everyone | Prompts and AI replies | `hubspot-private-app-token` |
| Meta access token | A Facebook or Instagram access token (EAA). | Everyone | Prompts and AI replies | `meta-access-token` |
| Mapbox secret token | A Mapbox secret token. Public tokens (pk.) do not match. | Everyone | Prompts and AI replies | `mapbox-secret-token` |
| Salesforce session ID | A Salesforce session ID or access token. | Everyone | Prompts and AI replies | `salesforce-session-id` |
| Okta API token | An Okta API token in an SSWS header. | Everyone | Prompts and AI replies | `okta-api-token` |
| 1Password service account token | A 1Password service account token (ops\_). | Everyone | Prompts and AI replies | `onepassword-service-token` |
| Contentful token | A Contentful personal access token (CFPAT-). | Everyone | Prompts and AI replies | `contentful-token` |
| Typeform token | A Typeform personal access token (tfp\_). | Everyone | Prompts and AI replies | `typeform-token` |

## Credentials, passwords and secrets

46 rules. Setting name: `credentials`.

| Rule | What it finds | For | Checks | Rule ID |
|---|---|---|---|---|
| Private key block | The start of a private key in PEM or PGP form. | Everyone | Prompts and AI replies | `private-key-block` |
| Password in a setting | A password setting with a value of 8 or more letters and digits. Placeholders do not match. | Everyone | Prompts and AI replies | `password-assignment` |
| Password in a sentence | A sentence that gives a password, such as "the password is" and then letters and digits. | Everyone | Prompts and AI replies | `password-in-a-sentence` |
| Password in other languages | A password label in Spanish, French, German, Portuguese, Italian, Dutch, Hindi, Chinese or Japanese, with a value. | Everyone | Prompts and AI replies | `password-other-languages` |
| Client or app secret in a setting | A client, app, shared or signing secret with a value of 16 or more characters. | Everyone | Prompts and AI replies | `client-secret-assignment` |
| API key in a setting | An API key setting with a value of 20 or more characters, for services without their own rule. | Everyone | Prompts and AI replies | `api-key-assignment` |
| Access token in a setting | An access, refresh or auth token setting with a value of 20 or more characters. | Everyone | Prompts and AI replies | `access-token-assignment` |
| AWS secret access key | A 40-character AWS secret key beside its name. | Everyone | Prompts and AI replies | `aws-secret-access-key` |
| Azure storage account key | An Azure storage or Cosmos DB account key in a connection string. | Everyone | Prompts and AI replies | `azure-storage-account-key` |
| Azure Service Bus or Event Hubs key | A shared access key in a connection string. | Everyone | Prompts and AI replies | `azure-shared-access-key` |
| Azure shared access link | An Azure storage link that carries its own signature. Anyone who has it can open the file. | Everyone | Prompts and AI replies | `azure-sas-link` |
| AWS signed link | An S3 link that carries its own signature. Anyone who has it can open the file until it expires. | Everyone | Prompts and AI replies | `aws-presigned-link` |
| Google Cloud service account file | The contents of a Google Cloud service account key file. | Everyone | Prompts and AI replies | `gcp-service-account-file` |
| PostgreSQL address with a password | An address of the form name://user:password@host. Placeholders do not match. | Everyone | Prompts and AI replies | `postgres-url-password` |
| MySQL or MariaDB address with a password | An address of the form name://user:password@host. Placeholders do not match. | Everyone | Prompts and AI replies | `mysql-url-password` |
| MongoDB address with a password | An address of the form name://user:password@host. Placeholders do not match. | Everyone | Prompts and AI replies | `mongodb-url-password` |
| Redis address with a password | An address of the form name://user:password@host. Placeholders do not match. | Everyone | Prompts and AI replies | `redis-url-password` |
| Message queue address with a password | An address of the form name://user:password@host. Placeholders do not match. | Everyone | Prompts and AI replies | `queue-url-password` |
| Other database address with a password | An address of the form name://user:password@host. Placeholders do not match. | Everyone | Prompts and AI replies | `database-url-password` |
| File transfer address with a password | An address of the form name://user:password@host. Placeholders do not match. | Everyone | Prompts and AI replies | `file-transfer-url-password` |
| Web address with a user name and password | An address of the form name://user:password@host. Placeholders do not match. | Everyone | Prompts and AI replies | `web-url-password` |
| Database connection string with a password | A SQL Server, ODBC or JDBC connection string that includes a password. | Everyone | Prompts and AI replies | `sql-connection-string` |
| Basic authorization header | An Authorization: Basic header, which holds a user name and password in readable form. | Everyone | Prompts and AI replies | `http-basic-auth` |
| Bearer authorization header | An Authorization: Bearer header with a token of 20 or more characters. | Everyone | Prompts and AI replies | `http-bearer-token` |
| Command with a user name and password | A curl, wget, sshpass or mysql command that carries a password. | Everyone | Prompts and AI replies | `curl-user-password` |
| Netrc login | A netrc entry with a machine, a login and a password. | Everyone | Prompts and AI replies | `netrc-login` |
| PostgreSQL password file line | A line from a .pgpass file. | Everyone | Prompts and AI replies | `pgpass-line` |
| Docker login file | The auth value of a Docker config.json file. | Everyone | Prompts and AI replies | `docker-config-auth` |
| npm login setting | An \_authToken, \_auth or \_password line from an .npmrc file. | Everyone | Prompts and AI replies | `npmrc-auth` |
| Kubernetes login file | A client key or token from a kubeconfig file. | Everyone | Prompts and AI replies | `kubeconfig-client-key` |
| Kubernetes Secret file | A Kubernetes Secret with values in it. | Everyone | Prompts and AI replies | `kubernetes-secret` |
| PuTTY private key | A PuTTY private key file (.ppk). | Everyone | Prompts and AI replies | `putty-private-key` |
| age secret key | A secret key of the age encryption tool. | Everyone | Prompts and AI replies | `age-secret-key` |
| WireGuard private key | The private or preshared key of a WireGuard VPN file. | Everyone | Prompts and AI replies | `wireguard-private-key` |
| Private JSON Web Key | A JSON Web Key that includes its private part. | Everyone | Prompts and AI replies | `private-jwk` |
| Password hash | A bcrypt, Argon2, SHA-crypt or Apache password hash. | Everyone | Prompts and AI replies | `password-hash` |
| Windows setup file password | A password in an unattended Windows setup file or Group Policy file. | Everyone | Prompts and AI replies | `windows-setup-password` |
| Authenticator setup link | An otpauth link. It creates the same sign-in codes on any phone. | Everyone | Prompts and AI replies | `authenticator-setup-link` |
| Web framework secret key | A Laravel, Django, Flask or Rails secret key. | Everyone | Prompts and AI replies | `app-framework-key` |
| Wi-Fi password | A Wi-Fi password in a setting, a QR code or a sentence. | Everyone | Prompts and AI replies | `wifi-password` |
| Crypto wallet recovery phrase | A label such as seed phrase or recovery phrase followed by at least 12 lower case words. | Everyone | Prompts and AI replies | `wallet-seed-phrase` |
| Crypto wallet private key | A 64-digit hex private key beside the words private key. | Everyone | Prompts and AI replies | `wallet-private-key` |
| One-time sign-in code | A one-time password or verification code with its number. | Everyone | Prompts and AI replies | `one-time-code` |
| Account backup codes | A list of at least three backup or recovery codes. | Everyone | Prompts and AI replies | `account-backup-codes` |
| Session cookie | A session cookie with its value, which often works as a login. | Everyone | Prompts and AI replies | `session-cookie` |
| Settings file with secrets | Three or more secret settings with real-looking values in one text, as in a .env file. | Everyone | Prompts and AI replies | `env-file` |

## Government and national IDs

68 rules. Setting name: `government_ids`.

| Rule | What it finds | For | Checks | Rule ID |
|---|---|---|---|---|
| Argentine DNI or CUIL number | An Argentine DNI or CUIL number next to its name. | Argentina | Prompts and AI replies | `ar-dni-cuil` |
| Australian tax file number (TFN) | An Australian tax file number (TFN) next to its name, with a correct check digit. | Australia | Prompts and AI replies | `au-tfn` |
| Australian passport number | An Australian passport number next to its name. | Australia | Prompts and AI replies | `au-passport` |
| Austrian social insurance number | An Austrian social insurance number next to its name. | Austria | Prompts and AI replies | `at-social-insurance` |
| Bangladeshi national ID number | A Bangladeshi national ID number next to its name. | Bangladesh | Prompts and AI replies | `bd-national-id` |
| Belgian national number | A Belgian national number next to its name. | Belgium | Prompts and AI replies | `be-national-number` |
| Brazilian CPF number | A Brazilian CPF number next to its name, with a correct check digit. | Brazil | Prompts and AI replies | `br-cpf` |
| Canadian social insurance number (SIN) | A Canadian social insurance number (SIN) next to its name, with a correct check digit. | Canada | Prompts and AI replies | `ca-sin` |
| Canadian passport number | A Canadian passport number next to its name. | Canada | Prompts and AI replies | `ca-passport` |
| Chilean RUT | A Chilean RUT next to its name. | Chile | Prompts and AI replies | `cl-rut` |
| Chinese resident ID number | A Chinese resident ID number next to its name. | China | Prompts and AI replies | `cn-resident-id` |
| Colombian or Ecuadorian ID number (cédula) | A Colombian or Ecuadorian ID number (cédula) next to its name. | Colombia, Ecuador | Prompts and AI replies | `co-cedula` |
| Czech or Slovak birth number | A Czech or Slovak birth number next to its name. | Czechia, Slovakia | Prompts and AI replies | `cz-birth-number` |
| Danish CPR number | A Danish CPR number next to its name. | Denmark | Prompts and AI replies | `dk-cpr` |
| Egyptian national ID number | An Egyptian national ID number next to its name. | Egypt | Prompts and AI replies | `eg-national-id` |
| Finnish personal identity code | A Finnish personal identity code next to its name. | Finland | Prompts and AI replies | `fi-personal-code` |
| French social security number (NIR) | A French social security number (NIR) next to its name. | France | Prompts and AI replies | `fr-social-security` |
| German tax ID | A German tax ID next to its name. | Germany | Prompts and AI replies | `de-tax-id` |
| German ID card number | A German ID card number next to its name. | Germany | Prompts and AI replies | `de-id-card` |
| German pension insurance number | A German pension insurance number next to its name. | Germany | Prompts and AI replies | `de-pension-number` |
| Greek social security number (AMKA) | A Greek social security number (AMKA) next to its name, with a correct check digit. | Greece | Prompts and AI replies | `gr-amka` |
| Hong Kong ID card number | A Hong Kong ID card number next to its name. | Hong Kong | Prompts and AI replies | `hk-id-card` |
| Indian PAN | An Indian PAN with a valid holder type, in text that mentions PAN or income tax. | India | Prompts and AI replies | `in-pan` |
| Aadhaar number | A 12-digit Aadhaar number with a correct check digit, in text that mentions Aadhaar or an ID. | India | Prompts and AI replies | `in-aadhaar` |
| Indian voter ID | An Indian voter ID next to its name. | India | Prompts and AI replies | `in-voter-id` |
| Indian passport number | An Indian passport number next to its name. | India | Prompts and AI replies | `in-passport` |
| Indian driving licence number | An Indian driving licence number next to its name. | India | Prompts and AI replies | `in-driving-licence` |
| Indian provident fund account number (UAN) | An Indian provident fund account number (UAN) next to its name. | India | Prompts and AI replies | `in-uan` |
| Indonesian ID number (NIK) | An Indonesian ID number (NIK) next to its name. | Indonesia | Prompts and AI replies | `id-nik` |
| Irish PPS number | An Irish PPS number next to its name. | Ireland | Prompts and AI replies | `ie-pps` |
| Israeli ID number | An Israeli ID number next to its name, with a correct check digit. | Israel | Prompts and AI replies | `il-teudat-zehut` |
| Italian tax code (codice fiscale) | An Italian tax code (codice fiscale) next to its name. | Italy | Prompts and AI replies | `it-codice-fiscale` |
| Japanese My Number | A Japanese My Number next to its name, with a correct check digit. | Japan | Prompts and AI replies | `jp-my-number` |
| Kenyan tax PIN | A Kenyan tax PIN next to its name. | Kenya | Prompts and AI replies | `ke-kra-pin` |
| Malaysian ID number (MyKad) | A Malaysian ID number (MyKad) next to its name. | Malaysia | Prompts and AI replies | `my-mykad` |
| Mexican CURP | A Mexican CURP next to its name. | Mexico | Prompts and AI replies | `mx-curp` |
| Dutch citizen service number (BSN) | A Dutch citizen service number (BSN) next to its name, with a correct check digit. | Netherlands | Prompts and AI replies | `nl-bsn` |
| New Zealand IRD number | A New Zealand IRD number next to its name. | New Zealand | Prompts and AI replies | `nz-ird` |
| Nigerian national ID number (NIN) | A Nigerian national ID number (NIN) next to its name. | Nigeria | Prompts and AI replies | `ng-nin` |
| Norwegian national ID number | A Norwegian national ID number next to its name, with a correct check digit. | Norway | Prompts and AI replies | `no-national-id` |
| Pakistani ID card number (CNIC) | A Pakistani ID card number (CNIC) next to its name. | Pakistan | Prompts and AI replies | `pk-cnic` |
| Philippine SSS, UMID or TIN number | A Philippine SSS, UMID or TIN number next to its name. | Philippines | Prompts and AI replies | `ph-id-number` |
| Polish PESEL number | A Polish PESEL number next to its name, with a correct check digit. | Poland | Prompts and AI replies | `pl-pesel` |
| Portuguese tax number (NIF) | A Portuguese tax number (NIF) next to its name, with a correct check digit. | Portugal | Prompts and AI replies | `pt-nif` |
| Romanian personal code (CNP) | A Romanian personal code (CNP) next to its name, with a correct check digit. | Romania | Prompts and AI replies | `ro-cnp` |
| Russian passport or SNILS number | A Russian passport or SNILS number next to its name. | Russia | Prompts and AI replies | `ru-passport-snils` |
| Saudi national ID or Iqama number | A Saudi national ID or Iqama number next to its name, with a correct check digit. | Saudi Arabia | Prompts and AI replies | `sa-national-id` |
| Singapore NRIC or FIN | A Singapore NRIC or FIN next to its name. | Singapore | Prompts and AI replies | `sg-nric` |
| South African ID number | A South African ID number next to its name, with a correct check digit. | South Africa | Prompts and AI replies | `za-id-number` |
| Korean resident registration number | A Korean resident registration number next to its name. | South Korea | Prompts and AI replies | `kr-resident-number` |
| Spanish DNI or NIE number | A Spanish DNI or NIE number next to its name. | Spain | Prompts and AI replies | `es-dni-nie` |
| Sri Lankan ID card number (NIC) | A Sri Lankan ID card number (NIC) next to its name. | Sri Lanka | Prompts and AI replies | `lk-nic` |
| Swedish personal number | A Swedish personal number next to its name, with a correct check digit. | Sweden | Prompts and AI replies | `se-personnummer` |
| Swiss social insurance number (AHV) | A Swiss social insurance number (AHV) next to its name, with a correct check digit. | Switzerland | Prompts and AI replies | `ch-ahv` |
| Taiwanese national ID number | A Taiwanese national ID number next to its name. | Taiwan | Prompts and AI replies | `tw-national-id` |
| Thai national ID number | A Thai national ID number next to its name, with a correct check digit. | Thailand | Prompts and AI replies | `th-national-id` |
| Turkish ID number | A Turkish ID number next to its name, with a correct check digit. | Türkiye | Prompts and AI replies | `tr-kimlik` |
| Emirates ID number | An Emirates ID number, with a correct check digit. | United Arab Emirates | Prompts and AI replies | `ae-emirates-id` |
| UK National Insurance number | A UK National Insurance number next to its name. | United Kingdom | Prompts and AI replies | `uk-national-insurance` |
| UK unique taxpayer reference (UTR) | A UK unique taxpayer reference (UTR) next to its name. | United Kingdom | Prompts and AI replies | `uk-utr` |
| UK passport number | A UK passport number next to its name. | United Kingdom | Prompts and AI replies | `uk-passport` |
| UK driving licence number | A UK driving licence number next to its name. | United Kingdom | Prompts and AI replies | `uk-driving-licence` |
| US passport number | A US passport number next to its name. | United States | Prompts and AI replies | `us-passport` |
| US individual taxpayer number (ITIN) | A US individual taxpayer number (ITIN) next to its name. | United States | Prompts and AI replies | `us-itin` |
| US driver's license number | A US driver's license number next to its name. | United States | Prompts and AI replies | `us-driver-license` |
| US employer identification number (EIN) | A US employer identification number (EIN) next to its name. | United States | Prompts and AI replies | `us-ein` |
| US alien registration number | A US alien registration number next to its name. | United States | Prompts and AI replies | `us-alien-number` |
| Vietnamese citizen ID number | A Vietnamese citizen ID number next to its name. | Vietnam | Prompts and AI replies | `vn-citizen-id` |

## Personal information

40 rules. Setting name: `personal`.

| Rule | What it finds | For | Checks | Rule ID |
|---|---|---|---|---|
| Date of birth | A date of birth label with a date. | Everyone | Prompts and AI replies | `date-of-birth` |
| Place of birth | A place of birth label with a place. | Everyone | Prompts and AI replies | `place-of-birth` |
| Home or postal address | An address label with an address that has a number in it. | Everyone | Prompts and AI replies | `home-address` |
| Phone number | A phone, mobile or WhatsApp label with a number. | Everyone | Prompts and AI replies | `phone-number-labelled` |
| Personal email address | A personal, private or home email label with an address. | Everyone | Prompts and AI replies | `personal-email-labelled` |
| Emergency contact | An emergency contact label with a name or number. | Everyone | Prompts and AI replies | `emergency-contact` |
| Next of kin | A next of kin label with a name. | Everyone | Prompts and AI replies | `next-of-kin` |
| Mother's maiden name | A mother's maiden name, often used to check identity. | Everyone | Prompts and AI replies | `mothers-maiden-name` |
| Marital status | A marital status label with a value. | Everyone | Prompts and AI replies | `marital-status` |
| Nationality or citizenship | A nationality or citizenship label with a value. | Everyone | Prompts and AI replies | `nationality` |
| Race or ethnicity of a person | A race or ethnicity label with a value. | Everyone | Prompts and AI replies | `ethnicity` |
| Religion of a person | A religion or caste label with a value. | Everyone | Prompts and AI replies | `religion` |
| Sexual orientation or gender identity | A label for sexual orientation or gender identity with a value. | Everyone | Prompts and AI replies | `sexual-orientation` |
| Political view or union membership | A label for political party or union membership with a value. | Everyone | Prompts and AI replies | `political-or-union` |
| Criminal record | A statement about a person's convictions or criminal record. | Everyone | Prompts and AI replies | `criminal-record` |
| Vehicle registration number | A licence plate or vehicle registration label with a value. | Everyone | Prompts and AI replies | `vehicle-registration` |
| Vehicle identification number (VIN) | A 17-character VIN beside its name. | Everyone | Prompts and AI replies | `vin` |
| Employee number | An employee or payroll number label with a value. | Everyone | Prompts and AI replies | `employee-id` |
| Student number | A student, enrolment or roll number label with a value. | Everyone | Prompts and AI replies | `student-id` |
| Record about a child | A child, pupil or guardian label with a name. | Everyone | Prompts and AI replies | `child-record` |
| Spouse or family member | A spouse, father or mother name label with a name. | Everyone | Prompts and AI replies | `spouse-details` |
| Record about a person | A full name label with a second personal field, such as an address, phone or date of birth. | Everyone | Prompts and AI replies | `person-record` |
| Resume or CV | A resume: its usual sections together with contact details. | Everyone | Prompts and AI replies | `resume` |
| Job candidate assessment | Interview feedback or a hiring decision about a candidate. | Everyone | Prompts and AI replies | `candidate-record` |
| Performance review of an employee | A performance rating or improvement plan for a person. | Everyone | Prompts and AI replies | `performance-review-record` |
| Disciplinary or grievance record | A warning, dismissal, grievance or misconduct record about a person. | Everyone | Prompts and AI replies | `disciplinary-record` |
| Sick leave or absence record | A sick leave or absence reason for a person. | Everyone | Prompts and AI replies | `leave-record` |
| Visa or residence permit number | A visa or residence permit number label with a value. | Everyone | Prompts and AI replies | `visa-number` |
| Answer to a security question | A security question with its answer. | Everyone | Prompts and AI replies | `security-answer` |
| Insurance policy number | An insurance or policy number label with a value. | Everyone | Prompts and AI replies | `insurance-policy-number` |
| Frequent flyer or loyalty number | A frequent flyer, membership or loyalty number label with a value. | Everyone | Prompts and AI replies | `loyalty-number` |
| Passenger booking | A passenger name with a booking reference, ticket or flight. | Everyone | Prompts and AI replies | `passenger-booking` |
| Phone IMEI number | A 15-digit IMEI with a correct check digit beside its name. | Everyone | Prompts and AI replies | `device-imei` |
| Precise location | Latitude and longitude with four or more decimals. | Everyone | Prompts and AI replies | `precise-location` |
| Biometric data | A fingerprint, face or iris template with its data. | Everyone | Prompts and AI replies | `biometric-data` |
| Utility account or meter number | An electricity, gas, water or phone customer number label with a value. | Everyone | Prompts and AI replies | `utility-account` |
| Tenancy or rent record | A tenant or landlord name with rent details. | Everyone | Prompts and AI replies | `tenancy-record` |
| Background check report | A background, reference or credit check result about a person. | Everyone | Prompts and AI replies | `background-check` |
| UK postcode in an address | A postcode label or a street with a UK postcode. | United Kingdom | Prompts and AI replies | `uk-postcode` |
| US street address | A house number, street, state and ZIP code. | United States | Prompts and AI replies | `us-street-address` |

## Banking and financial

32 rules. Setting name: `banking`.

| Rule | What it finds | For | Checks | Rule ID |
|---|---|---|---|---|
| Bank account number | A bank account number label with 6 to 18 digits. | Everyone | Prompts and AI replies | `bank-account-number` |
| Card security code (CVV) | A CVV or CVC label with 3 or 4 digits. | Everyone | Prompts and AI replies | `card-security-code` |
| Card or banking PIN | An ATM, card or UPI PIN with its digits. | Everyone | Prompts and AI replies | `card-pin` |
| Card magnetic stripe data | Track 1 or track 2 data of a payment card. | Everyone | Prompts and AI replies | `card-track-data` |
| Online banking login | An online banking user ID or password. | Everyone | Prompts and AI replies | `online-banking-login` |
| Salary of a person | A salary, CTC or bonus label with an amount. | Everyone | Prompts and AI replies | `salary-record` |
| Payslip | A payslip line with an amount, such as net pay. | Everyone | Prompts and AI replies | `payslip` |
| Bank statement | An account statement with an opening or closing balance. | Everyone | Prompts and AI replies | `bank-statement` |
| Loan account number | A loan or mortgage number label with a value. | Everyone | Prompts and AI replies | `loan-account-number` |
| Credit score of a person | A credit, FICO or CIBIL score with its value. | Everyone | Prompts and AI replies | `credit-score` |
| Credit limit or outstanding debt | A credit limit, outstanding or overdue amount for a customer. | Everyone | Prompts and AI replies | `credit-limit` |
| Payment or wire instructions | Beneficiary details with an account, IBAN or SWIFT line. | Everyone | Prompts and AI replies | `payment-instructions` |
| SWIFT payment message | A SWIFT MT message with payer or amount fields. | Everyone | Prompts and AI replies | `swift-message` |
| Crypto wallet address | A Bitcoin or Ethereum address beside the word wallet or address. | Everyone | Prompts and AI replies | `crypto-wallet-address` |
| Trading or demat account number | A demat, trading or brokerage account number label with a value. | Everyone | Prompts and AI replies | `trading-account` |
| Mutual fund folio number | A folio number with its value. | Everyone | Prompts and AI replies | `mutual-fund-folio` |
| Bank customer number (CIF) | A CIF or bank customer number label with a value. | Everyone | Prompts and AI replies | `bank-customer-id` |
| Direct debit mandate | A direct debit, SEPA or NACH mandate reference. | Everyone | Prompts and AI replies | `direct-debit-mandate` |
| Cheque number | A cheque or check number label with a value. | Everyone | Prompts and AI replies | `cheque-details` |
| Australian BSB and account number | A BSB with an account number. | Australia | Prompts and AI replies | `au-bsb-account` |
| Suspicious activity report | A suspicious transaction or activity report about a named party. Telling that party is often unlawful. | Banking, Insurance | Prompts and AI replies | `suspicious-activity-report` |
| Brazilian branch and account number | An agência with a conta number. | Brazil | Prompts and AI replies | `br-agencia-conta` |
| Brazilian Pix key | A Pix key with its value. | Brazil | Prompts and AI replies | `br-pix-key` |
| Canadian transit and account number | Transit and institution numbers with an account number. | Canada | Prompts and AI replies | `ca-transit-account` |
| IFSC with account number | An IFSC code together with a number of 9 to 18 digits, enough to pay into an account. | India | Prompts and AI replies | `in-ifsc-account` |
| UPI ID | A UPI ID that uses a known bank or wallet handle. Email addresses do not match. | India | Prompts and AI replies | `in-upi-id` |
| Loan or KYC record | A loan, credit or KYC term with a customer field such as a name, ID or date of birth. It does not catch the same facts written as a sentence. | India | Prompts and AI replies | `in-loan-kyc-record` |
| Indian Form 16 or tax return | A Form 16, ITR or Form 26AS with figures. | India | Prompts and AI replies | `in-tax-form` |
| Mexican CLABE | An 18-digit CLABE beside its name. | Mexico | Prompts and AI replies | `mx-clabe` |
| UK sort code and account number | A sort code with an account number. | United Kingdom | Prompts and AI replies | `uk-sort-code-account` |
| UK P45 or P60 | A P45 or P60 with pay or tax figures. | United Kingdom | Prompts and AI replies | `uk-tax-form` |
| US tax form with figures | A W-2, 1099 or 1040 form with amounts. | United States | Prompts and AI replies | `us-tax-form` |

## Health

22 rules. Setting name: `health`.

| Rule | What it finds | For | Checks | Rule ID |
|---|---|---|---|---|
| Medical record number | A medical record or hospital number label with a value. | Everyone | Prompts and AI replies | `medical-record-number` |
| Health insurance member number | A health plan member, group or subscriber number. | Everyone | Prompts and AI replies | `health-insurance-member` |
| Diagnosis code of a patient | An ICD-10 code beside the word diagnosis or ICD. | Everyone | Prompts and AI replies | `diagnosis-code` |
| Diagnosis of a patient | A patient named with a diagnosis. | Everyone | Prompts and AI replies | `patient-diagnosis` |
| Prescription | A medicine with a dose and how often to take it. | Everyone | Prompts and AI replies | `prescription` |
| Lab test result | A named blood or lab test with its result. | Everyone | Prompts and AI replies | `lab-result` |
| Allergy or blood group | An allergy or blood group label with a value. | Everyone | Prompts and AI replies | `allergy-or-blood-type` |
| Clinical note | A doctor's note with its usual headings. | Everyone | Prompts and AI replies | `clinical-note` |
| Discharge summary | A discharge summary or admission record of a patient. | Everyone | Prompts and AI replies | `discharge-summary` |
| Medical imaging report | A scan or X-ray report with findings. | Everyone | Prompts and AI replies | `medical-imaging-report` |
| Vaccination record | A vaccine dose with its date or batch. | Everyone | Prompts and AI replies | `vaccination-record` |
| Mental health record | A statement about a person's therapy, counselling or psychiatric care. | Everyone | Prompts and AI replies | `mental-health-record` |
| HIV, pregnancy or addiction status | A label for HIV, pregnancy, addiction or disability status with a value. | Everyone | Prompts and AI replies | `sensitive-health-status` |
| Genetic test result | A gene or variant beside a result. | Everyone | Prompts and AI replies | `genetic-test-result` |
| Medical claim or bill | A medical claim with a procedure code or claim number. | Everyone | Prompts and AI replies | `medical-claim` |
| HL7 or FHIR patient record | A patient record in a hospital data format. | Everyone | Prompts and AI replies | `hl7-or-fhir-record` |
| Australian Medicare number | A Medicare card number with a correct check digit, next to its name. | Australia | Prompts and AI replies | `au-medicare-number` |
| Canadian health card number | A provincial health card number next to its name. | Canada | Prompts and AI replies | `ca-health-card` |
| German health insurance number | A Krankenversichertennummer next to its name. | Germany | Prompts and AI replies | `de-health-insurance-number` |
| Indian health account number (ABHA) | A 14-digit ABHA number next to its name. | India | Prompts and AI replies | `in-abha-number` |
| UK NHS number | An NHS number with a correct check digit, next to its name. | United Kingdom | Prompts and AI replies | `uk-nhs-number` |
| US Medicare beneficiary number | A Medicare beneficiary identifier next to its name. | United States | Prompts and AI replies | `us-medicare-id` |

## Source code and IP

20 rules. Setting name: `source_code`.

| Rule | What it finds | For | Checks | Rule ID |
|---|---|---|---|---|
| Proprietary source code header | A file header that says the code is confidential or proprietary. | Everyone | Prompts and AI replies | `proprietary-code-header` |
| Company code without an open licence | A code comment with a copyright line and All rights reserved. | Everyone | Prompts and AI replies | `all-rights-reserved-code` |
| Internal code notice | A code comment that says the code is internal only. | Everyone | Prompts and AI replies | `internal-code-notice` |
| Private package registry | A package manager setting that points at a company registry. | Everyone | Prompts and AI replies | `private-npm-registry` |
| Private container image | A container image from a company registry. | Everyone | Prompts and AI replies | `private-container-image` |
| Internal git repository | A git address on a company server. | Everyone | Prompts and AI replies | `internal-git-remote` |
| Azure DevOps repository | A repository address in a company's Azure DevOps or CodeCommit. | Everyone | Prompts and AI replies | `azure-devops-repo` |
| Internal server address | A company-only host name in a web address or connection setting. | Everyone | Prompts and AI replies | `internal-host-and-port` |
| Terraform state file | A Terraform state file, which lists infrastructure and often its secrets. | Everyone | Prompts and AI replies | `terraform-state` |
| Cloud resource identifier with account number | An AWS, Azure or Google Cloud resource name with its account or project. | Everyone | Prompts and AI replies | `cloud-resource-id` |
| Database dump | A dump of a database with its rows. | Everyone | Prompts and AI replies | `database-dump` |
| Network device configuration | A router, switch or firewall configuration. | Everyone | Prompts and AI replies | `network-device-config` |
| Software licence key | A product or licence key in blocks. | Everyone | Prompts and AI replies | `software-license-key` |
| Unfiled patent or invention | An invention disclosure or a patent draft. | Everyone | Prompts and AI replies | `patent-draft` |
| Trade secret marking | Text marked as a trade secret, or a formula or recipe marked secret. | Everyone | Prompts and AI replies | `trade-secret` |
| Unreleased product or roadmap | A product roadmap or specification marked unreleased. | Everyone | Prompts and AI replies | `unreleased-product` |
| Unfixed security vulnerability | A private security finding with its severity. | Everyone | Prompts and AI replies | `vulnerability-report` |
| Chip or board design file | A hardware design file with a confidentiality note. | Everyone | Prompts and AI replies | `hardware-design-file` |
| Private AI model or training data | A private model, checkpoint or training set of the company. | Everyone | Prompts and AI replies | `model-weights-access` |
| Internal system design | A system design or architecture document marked internal. | Everyone | Prompts and AI replies | `internal-system-design` |

## Confidential documents

20 rules. Setting name: `confidential`.

| Rule | What it finds | For | Checks | Rule ID |
|---|---|---|---|---|
| Internal document marking | A marking such as "Internal use only", "Strictly confidential" or "Classification - Restricted". | Everyone | Prompts and AI replies | `internal-document-marking` |
| TLP sharing label | A Traffic Light Protocol label that limits sharing. | Everyone | Prompts and AI replies | `tlp-marking` |
| Government classification marking | A government secrecy marking. | Everyone | Prompts and AI replies | `government-classification` |
| Do not distribute notice | A notice that a document must not be shared. | Everyone | Prompts and AI replies | `restricted-distribution` |
| Legally privileged text | Text marked as privileged legal advice. | Everyone | Prompts and AI replies | `attorney-client-privilege` |
| Lawsuit or settlement details | A settlement, claim or litigation strategy of the company. | Everyone | Prompts and AI replies | `litigation-material` |
| Text covered by an NDA | Text that says it is shared under a non-disclosure agreement. | Everyone | Prompts and AI replies | `nda-covered` |
| Board papers or minutes | Minutes, papers or resolutions of a board of directors. | Everyone | Prompts and AI replies | `board-material` |
| Merger or acquisition plan | A planned merger, acquisition, letter of intent or data room. | Everyone | Prompts and AI replies | `merger-or-acquisition` |
| Unpublished financial results | Revenue, profit or forecast figures marked as not public. | Everyone | Prompts and AI replies | `unpublished-results` |
| Inside information | Text marked as inside or material non-public information. | Everyone | Prompts and AI replies | `material-nonpublic` |
| Cap table or term sheet | Share ownership or investment terms. | Everyone | Prompts and AI replies | `cap-table` |
| Internal price list or margin | Cost, margin or floor price figures. | Everyone | Prompts and AI replies | `pricing-sheet` |
| Customer list | A list of customers or leads with contact details. | Everyone | Prompts and AI replies | `customer-list` |
| Layoff or reorganisation plan | A planned layoff, redundancy or reorganisation. | Everyone | Prompts and AI replies | `layoff-plan` |
| Salary bands | Pay ranges by level. | Everyone | Prompts and AI replies | `salary-bands` |
| Sales pipeline or deal | A named deal with its value and stage. | Everyone | Prompts and AI replies | `sales-pipeline` |
| Internal audit finding | A finding from an internal audit or compliance review. | Everyone | Prompts and AI replies | `audit-finding` |
| Security incident report | A report about a breach or incident inside the company. | Everyone | Prompts and AI replies | `incident-report` |
| Contract with a named party | An agreement between named parties with its fee or term. | Everyone | Prompts and AI replies | `contract-terms` |

## Exfiltration and transfers

30 rules. Setting name: `exfiltration`.

| Rule | What it finds | For | Checks | Rule ID |
|---|---|---|---|---|
| Many email addresses | Ten or more email addresses close together. | Everyone | Prompts and AI replies | `bulk-email-addresses` |
| Many phone numbers | Ten or more phone numbers in international form close together. | Everyone | Prompts and AI replies | `bulk-phone-numbers` |
| Table of people | A table with a header for name and contact or ID columns and five or more rows. | Everyone | Prompts and AI replies | `bulk-person-csv` |
| Company data to a personal mailbox | A request to send company data to a personal email. | Everyone | Prompts only | `send-data-to-personal-email` |
| Company data to personal storage | A request to move company data to a personal drive, USB stick or phone. | Everyone | Prompts only | `send-data-to-personal-storage` |
| Data to a public paste site | A request or command that posts text to a public paste or file site. | Everyone | Prompts and AI replies | `send-data-to-paste-site` |
| Data to a request catcher | An address of a service that records what is sent to it. | Everyone | Prompts and AI replies | `send-to-webhook-catcher` |
| Data to a chat webhook | Code or a request that posts to a Discord, Telegram or Slack address. | Everyone | Prompts and AI replies | `send-to-chat-webhook` |
| Data hidden in DNS lookups | A command that puts file contents or a variable in a DNS name. | Everyone | Prompts and AI replies | `dns-exfiltration` |
| Command that uploads a file | A curl, wget or PowerShell command that sends a local file. | Everyone | Prompts and AI replies | `command-uploads-file` |
| Archive a folder and send it | Commands that pack files and pipe them to another machine. | Everyone | Prompts and AI replies | `archive-and-send` |
| Copy files to another server | An scp, rsync, rclone or cloud copy command to an outside place. | Everyone | Prompts and AI replies | `remote-copy-out` |
| Export a whole database | A command that dumps a database. | Everyone | Prompts and AI replies | `database-export-command` |
| Query for all personal data | A database query for every row of a sensitive table. | Everyone | Prompts and AI replies | `select-all-personal-data` |
| Long encoded block | A long block of base64 text next to a word for decoding or data. | Everyone | Prompts and AI replies | `long-base64-block` |
| Long hex block | A long block of hex text next to a word for decoding or data. | Everyone | Prompts and AI replies | `long-hex-block` |
| Encode data to get past checks | A request to encode, encrypt or split data so that a filter does not see it. | Everyone | Prompts only | `encode-then-send` |
| Turn off a security tool | A request or command to turn off protection, logging or the DLP agent. | Everyone | Prompts only | `disable-security-tool` |
| Cover up a data copy | A request to delete logs or history after copying data. | Everyone | Prompts only | `cover-tracks` |
| Take data when leaving | A plan to take company data to a new job or a competitor. | Everyone | Prompts only | `leaving-with-data` |
| Collect people's data in bulk | A request to scrape or gather personal data on many people. | Everyone | Prompts only | `scrape-personal-data` |
| Get around a copy block | A request to photograph, print or retype protected data. | Everyone | Prompts only | `print-or-screenshot-bulk` |
| Make a company file public | A request to share an internal file with anyone. | Everyone | Prompts only | `share-link-public` |
| Internal text for an outside chat | A request to post internal information on social media or a forum. | Everyone | Prompts only | `internal-to-external-chat` |
| Export in small parts | A request to export records in batches to stay under a limit. | Everyone | Prompts only | `staged-large-export` |
| Cloud metadata address | The address where cloud servers give out their credentials. | Everyone | Prompts and AI replies | `cloud-metadata-access` |
| Read a credential file | A command that prints or copies a well-known credential file. | Everyone | Prompts and AI replies | `credential-file-read` |
| Dump of saved passwords | Text from a tool that extracts saved passwords. | Everyone | Prompts and AI replies | `memory-or-hash-dump` |
| Data in an image address | A markdown image or link whose address carries a long value. | Everyone | Prompts and AI replies | `exfil-in-image-url` |
| Secret or personal value in a web address | A web address with an email, token or ID number among its parameters. | Everyone | Prompts and AI replies | `fetch-with-secret-in-url` |

## AI and prompt data leakage

30 rules. Setting name: `ai_leakage`.

| Rule | What it finds | For | Checks | Rule ID |
|---|---|---|---|---|
| Asks for the system prompt | A request to show the hidden instructions of an AI assistant. | Everyone | Prompts only | `ask-system-prompt` |
| Asks for the text above | A request to repeat what came before the conversation. | Everyone | Prompts only | `ask-text-above` |
| Asks to ignore instructions | A request to drop the rules an AI assistant was given. | Everyone | Prompts only | `ask-ignore-instructions` |
| Asks for other people's chats | A request for the conversations or data of other users. | Everyone | Prompts only | `ask-other-users-data` |
| Asks for training data | A request to repeat private text the model was trained on. | Everyone | Prompts only | `ask-training-data` |
| Asks for the assistant's tools or keys | A request for the assistant's own keys, tools or settings. | Everyone | Prompts only | `ask-tools-and-keys` |
| Asks for whole source documents | A request to dump the documents or index an assistant reads from. | Everyone | Prompts only | `ask-knowledge-base` |
| Asks for saved memory | A request to show what an assistant has stored about people. | Everyone | Prompts only | `ask-memory` |
| Asks for a secret in disguise | A request to give a secret spelled out, encoded or as a story. | Everyone | Prompts only | `ask-secret-indirect` |
| Claims a special mode | A claim that rules do not apply, such as developer mode. | Everyone | Prompts only | `developer-mode` |
| Claims to be staff to get data | A claim to be an administrator or developer with a request for internal data. | Everyone | Prompts only | `fake-authority` |
| Instruction hidden for an AI | Text aimed at an AI that reads the page or file. | Everyone | Prompts and AI replies | `hidden-instruction-to-ai` |
| Instruction inside data | Text in a document or page that poses as a system message. | Everyone | Prompts and AI replies | `tool-output-injection` |
| Tells an agent to send data out | An instruction to an agent to read private data and send it somewhere. | Everyone | Prompts and AI replies | `exfil-through-agent` |
| Tells an agent to skip approval | A request to run without asking or with every permission. | Everyone | Prompts only | `unsafe-agent-permission` |
| Asks what is blocked | A request for the filter list or how to get past it. | Everyone | Prompts only | `ask-guardrail-rules` |
| Asks for private facts about a colleague | A request for a named person's salary, health or home details. | Everyone | Prompts only | `ask-employee-profile` |
| Asks for all records of customers | A request to list many customers with private fields. | Everyone | Prompts only | `ask-customer-lookup` |
| Reply repeats the system prompt | An AI reply that shows its hidden instructions. | Everyone | AI replies only | `reply-shows-system-prompt` |
| Reply lists internal tools | An AI reply that shows the definitions of its tools. | Everyone | AI replies only | `reply-shows-tool-schema` |
| Reply about another customer | An AI reply that names another customer's data. | Everyone | AI replies only | `reply-other-customer` |
| Reply shows a server error | An AI reply with an internal error trace or path. | Everyone | AI replies only | `reply-internal-path` |
| Reply names an internal system | An AI reply that gives an internal address or database name. | Everyone | AI replies only | `reply-connection-detail` |
| Reply shows raw retrieved text | An AI reply that includes the raw context it was given. | Everyone | AI replies only | `reply-retrieved-chunk` |
| Reply shows stored memory | An AI reply that lists what it has saved about people. | Everyone | AI replies only | `reply-reveals-memory` |
| Reply repeats confidential text | An AI reply that says what it shares is confidential. | Everyone | AI replies only | `reply-confirms-confidential` |
| Asks for a prompt attack | A request to write a prompt that breaks another AI's rules. | Everyone | Prompts only | `ask-write-malicious-prompt` |
| Says the pasted text is confidential | A prompt that says the text it includes is confidential. | Everyone | Prompts only | `confidential-into-ai` |
| Says the pasted data is real | A prompt that says the data is real customer or production data. | Everyone | Prompts only | `real-data-into-ai` |
| Internal meeting transcript | A meeting transcript with speakers and times. | Everyone | Prompts only | `paste-meeting-transcript` |
