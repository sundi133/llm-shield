---
title: Block identity document images
layout: default
nav_order: 81
permalink: /identity-document-images/
description: "Stop people uploading photos or scans of passports, Aadhaar cards, PAN cards, payment cards or your own document types to AI sites. Shield's model looks at each uploaded image and blocks the types you pick."
---

# Block identity document images
{: .no_toc }

People paste and upload images into AI chat sites: a phone photo of a
passport, a scan of an Aadhaar card, a screenshot of a bank statement. Text
rules cannot see inside a picture. The **Identity Document Images**
guardrail can: Shield's own model looks at each uploaded image and blocks the
document types you choose.

<details open markdown="block">
<summary>On this page</summary>
{: .text-delta }
1. TOC
{:toc}
</details>

---

## What it does

When a user adds an image to an AI site in Chrome, Edge or Firefox (file
picker, drag and drop, or paste), the Votal browser extension sends it to
Shield before the site receives it. If your tenant has turned on Identity
Document Images, Shield:

1. reads the image, whatever its format or file name;
2. asks your Shield model, in one call, whether the image shows any of the
   document types you picked (and, if you chose, whether it breaks any of
   your custom policies);
3. returns a verdict the extension acts on.

In **enforce** mode a match stops the upload. The user sees, for example:

> Blocked by Shield. Attachment 'IMG_2231.jpg': "Identity document images"
> policy: Image looks like a Passport.

In **monitor** mode the upload goes through and the event is flagged in
Telemetry, like every other guardrail.

Any client that calls `POST /guardrails/file` gets the same check, not only
the extension.

## Turn it on

In the tenant portal, open **Guardrails**, click **Add guardrail** under input
guardrails and choose **Identity Document Images**. Then:

1. **Document types to stop**: tick any of the built-in types.

   | Type | What the model looks for |
   |---|---|
   | Passport | Data page or cover: photo, MRZ lines starting `P<`, passport number |
   | Aadhaar card | Aadhaar card or e-Aadhaar letter: 12-digit number in groups of 4, UIDAI |
   | PAN card | Income Tax Department card with a 10-character PAN |
   | Driving licence | A driving licence from any country |
   | National ID card | A government identity or residence card from any country |
   | Voter ID card | Voter identity card, for example the EPIC card |
   | Payment card | A credit, debit or prepaid card showing its number |
   | Cheque or bank statement | A cheque, cancelled cheque or account statement |
   | Visa or residence permit | A visa sticker, entry visa or residence or work permit |

2. **Your own document types** (optional, up to 20): give each a name and a
   short description of what it looks like, for example *Employee badge:
   blue photo badge with our logo and an employee number*. The description
   is what the model reads, so describe what is visible.
3. **Also apply my custom policies to images** (optional, off by default):
   the same model call also checks the image against your enabled input
   custom policies, the ones that already screen prompts. A match blocks or
   flags with that policy's own action and name. Sigma rules are skipped
   (they match text), and the first 25 policies are used.
4. Pick the **Action** (block, warn or log) and click **Save Changes**.

Each tenant sets this for itself. Teams can override it through policy
scopes like any other guardrail.

### Advanced settings

| Setting | Default | What it does |
|---|---|---|
| Minimum confidence | 0.8 | How sure the model must be before a type counts (0.5 to 0.99). Lower it if real documents get through; raise it if ordinary photos get blocked. Near misses are recorded in Telemetry to help you tune it. |
| Let an image through when it cannot be checked | off | When Shield cannot check an image (unreadable file, model error), enforce mode holds it. Turn this on to send it with a note instead. |

The same settings as JSON, if you prefer the **Settings (JSON)** box:

```json
{
  "document_types": ["passport", "aadhaar", "pan_card"],
  "custom_types": [
    {"name": "Employee badge", "description": "blue photo badge with our logo and an employee number"}
  ],
  "include_custom_policies": false,
  "min_confidence": 0.8,
  "fail_open": false
}
```

## Which images are checked

- **Formats**: PNG, JPEG, WebP, GIF (first frame), BMP, TIFF (first three
  pages), HEIC and HEIF (iPhone photos) and AVIF. The format is read from the
  file itself, so a renamed file is still checked.
- **Size**: up to 25 MB on the server; the extension sends files up to 10 MB.
  Larger files pass with a note, as before.
- **Not checked**: SVG files (screened as text), images inside PDF, Word or
  PowerPoint files, very small images such as icons, and uploads that never
  pass through the browser (a site's own Google Drive or OneDrive import, or
  its desktop and mobile apps).

## What users see

| Situation | Enforce mode | Monitor mode |
|---|---|---|
| The image matches a type you picked | Upload stopped, banner names the type | Sent, flagged in Telemetry |
| The image breaks one of your custom policies (if turned on) | That policy's action, banner names the policy | Sent, flagged |
| Shield cannot check the image | Held: "Could not check this image" | Sent with a note |
| The same, with "let an image through" on | Sent with "Image not checked" | Sent with a note |
| Nothing matches | Sent | Sent |

## Privacy

- The image is sent to your Shield model for this check, the same model that
  already reads prompts and extracted file text. With Votal's cloud service
  that model runs at the hosted model provider the service uses; with a
  self-hosted Shield it is your own.
- Shield never stores or logs the image. It is reduced to one small JPEG
  (1280 pixels on the long side) with all metadata removed, including GPS
  location, before the model sees it.
- Telemetry records only the format, the size and which type matched, never
  the picture.

## Self-hosted Shield

The check needs a model that accepts images. Qwen 3.5 does.

- **GPU server (vLLM)**: the default launch serves the model text only. Set
  `VLLM_LANGUAGE_MODEL_ONLY=false` on the model server and restart it. The
  vision part uses some extra GPU memory.
- **Hosted model (OpenRouter or Ollama)**: choose a model that accepts
  images. If the model refuses images, users see "the Shield model on this
  server does not accept images" and Shield stops asking it for 10 minutes.

Server settings (all optional):

| Variable | Default | Meaning |
|---|---|---|
| `SHIELD_IMAGE_MAX_BYTES` | 25 MB | Largest image the server will read |
| `SHIELD_IMAGE_MAX_SIDE` | 1280 | Long side, in pixels, of the image sent to the model |
| `SHIELD_IMAGE_MAX_PIXELS` | 60,000,000 | Largest image, in pixels, the server will decode |
| `SHIELD_IMAGE_DECODE_TIMEOUT_S` | 2 | Time allowed to read one image |
| `SHIELD_IMAGE_MODEL_TIMEOUT_S` | 20 | Time allowed for the model call |
| `SHIELD_IMAGE_CHECK` | on | Set `off` to stop this check on this server, for every tenant |

Upgrade note: on Shield builds before the "Read text in images" release, this
guardrail could be saved but did not run on uploads. After upgrading, tenants
that turned it on start getting its verdicts. Set `SHIELD_IMAGE_CHECK=off` to
keep the old behaviour while you review.

To apply your text policies (PII, keywords, regex, custom policies) to the
text inside images as well, see
[Apply your policies to text in images]({{ "/image-text-policies/" | relative_url }}).

## Accuracy

Detection quality depends on the model. Before you turn on enforce mode,
run in monitor mode for a few days and review the flagged uploads in
Telemetry. Operators can measure their own model with
`scripts/id_image_bench.py`, which scores a labelled set of specimen images
and reports detection and false-positive rates.
