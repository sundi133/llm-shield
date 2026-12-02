---
title: Apply your policies to text in images
layout: default
nav_order: 82
permalink: /image-text-policies/
description: "Read the text in screenshots, photos and scans that people upload to AI sites, and screen it with the same input policies that screen prompts and PDF files: PII, keywords, regex, custom policies and prompt injection."
---

# Apply your policies to text in images
{: .no_toc }

A screenshot of a customer list, a photo of a whiteboard with a password, a
picture of a PAN card: the text is in the pixels, so rules that read text
cannot see it. Turn on **Read Text in Images** and Shield reads the text in
every uploaded image, then screens it with the input policies you already
have, exactly as it screens the text of a PDF or Word file.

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
Shield (`POST /guardrails/file`) before the site receives it. With Read Text
in Images on, Shield:

1. reads the image, whatever its format or file name;
2. asks your Shield model to write out all the text it can see (OCR);
3. screens that text, plus the file name, with your input guardrails:
   PII detection, financial identifiers, keyword blocklist, custom regex,
   custom policies, prompt injection and the rest;
4. returns one verdict that the extension acts on.

If you also use [Identity Document Images]({{ "/identity-document-images/" | relative_url }}), both
checks run at the same time on each image, so turning both on costs one model
round trip, not two.

In **enforce** mode an image whose text breaks a policy is stopped, and the
banner names the policy, the same as for a blocked PDF. In **monitor** mode
it goes through and is flagged in Telemetry.

## Turn it on

1. In the tenant portal, open **Guardrails**.
2. Under input guardrails, click **Add guardrail** and choose
   **Read Text in Images**.
3. Click **Save Changes**.

That is all: the policies that judge the text are the input guardrails you
already have. To catch something new in images, add it as an ordinary input
policy (a keyword, a regex or a custom policy) and it applies to prompts,
files and images alike.

Each tenant sets this for itself, and teams can override it through policy
scopes like any other guardrail.

### Settings

| Setting | Default | What it does |
|---|---|---|
| `fail_open` | `false` | When Shield cannot read an image's text (unreadable file, model error, model without image support), enforce mode holds the upload. Set `true` to send it with the note "Image text not checked" instead. |
| `max_chars` | `6000` | Most text read from one image, from 500 to 20000. Text past the limit is not screened, and the response says the read was cut. |

```json
{
  "fail_open": false,
  "max_chars": 6000
}
```

## Example: stop PAN cards and PAN numbers

There are two ways, and you can use both:

- **The card itself**: in Identity Document Images, tick **PAN card**. This
  catches a photo or scan of the card even when the number is hard to read.
- **The number anywhere**: add a **Custom Regex** input guardrail with the
  PAN format `\b[A-Z]{5}[0-9]{4}[A-Z]\b`. With Read Text in Images on, this
  catches a PAN in a screenshot of a form, a spreadsheet or a chat, and the
  same rule already catches it when someone types or pastes it.

## Which images are read

- **Formats**: PNG, JPEG, WebP, GIF (first frame), BMP, TIFF (first three
  pages), HEIC and HEIF and AVIF. The format is read from the file itself, so
  a renamed file is still read.
- **Not read**: SVG files (screened as text, as before), very small images
  such as icons, images inside PDF, Word or PowerPoint files, and images sent
  inside chat messages through an API rather than uploaded as a file.

## What users see

| Situation | Enforce mode | Monitor mode |
|---|---|---|
| The image's text breaks a policy | Upload stopped, banner names the policy | Sent, flagged in Telemetry |
| The image has no text, or nothing matches | Sent | Sent |
| Shield cannot read the text | Held: "Could not check this image" | Sent with a note |
| The same, with `fail_open` on | Sent with "Image text not checked" | Sent with a note |

The response from `/guardrails/file` gains a `file.ocr` block, for example
`{"status": "read", "chars": 412, "truncated": false, "latency_ms": 1830}`.
`status` is `read`, `empty` (no text found) or `unscreened`. The text itself
is never returned.

## Privacy

- The image goes to your Shield model, the same model that already reads
  prompts and extracted file text. With Votal's cloud service that model runs
  at the hosted model provider the service uses; with a self-hosted Shield it
  is your own.
- Shield does not store the image. The text it reads is handled exactly like
  text extracted from a PDF: the guardrails screen it and Telemetry keeps the
  same short excerpt it keeps for files.

## Self-hosted Shield

Reading text needs a model that accepts images. Qwen 3.5 does.

- **GPU server (vLLM)**: the default launch serves the model text only. Set
  `VLLM_LANGUAGE_MODEL_ONLY=false` on the model server and restart it.
- **Hosted model (OpenRouter or Ollama)**: choose a model that accepts images.

Server settings (all optional):

| Variable | Default | Meaning |
|---|---|---|
| `SHIELD_IMAGE_OCR` | on | Set `off` to stop reading image text on this server, for every tenant |
| `SHIELD_IMAGE_CHECK` | on | Set `off` to stop the Identity Document Images check on this server |
| `SHIELD_IMAGE_OCR_MAX_TOKENS` | 2000 | Most text the model may write for one image |
| `SHIELD_IMAGE_OCR_MAX_SIDE` | 1600 | Long side, in pixels, of the image sent to the model for reading |
| `SHIELD_IMAGE_MODEL_TIMEOUT_S` | 20 | Time allowed for the model call |

## Accuracy and speed

Reading adds one model call per image, usually one to a few seconds. Run the
benchmark against your own model before you switch to enforce:

```bash
python scripts/image_ocr_bench.py --out /tmp/ocrbench
```

It draws synthetic screenshots, photos of screens and low-resolution copies
with known text, and reports how much of the text came back and how long the
model took.
