"""Read-only Gmail API client extracting metadata, headers, body, links, and attachment metadata."""

from __future__ import annotations

import asyncio
import base64
from dataclasses import dataclass, field
from html.parser import HTMLParser
import re

import httpx

from app.core.exceptions import OAuthFlowError
from app.schemas.responses import EmailAttachmentMetaDTO

_GMAIL_API_BASE = "https://gmail.googleapis.com/gmail/v1/users/me"
_URL_RE = re.compile(r"https?://[^\s<>\"'`)\]]+", re.I)


class _SafeHtmlTextAndLinkExtractor(HTMLParser):
    """Strips scripts/styles safely and extracts visible text + <a href> links without execution."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._skip_depth = 0
        self.text_parts: list[str] = []
        self.links: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        lower = tag.lower()
        if lower in {"script", "style", "noscript"}:
            self._skip_depth += 1
            return
        if lower == "a":
            for k, v in attrs:
                if k.lower() == "href" and v and v.strip().lower().startswith(("http://", "https://")):
                    self.links.append(v.strip())

    def handle_endtag(self, tag: str) -> None:
        lower = tag.lower()
        if lower in {"script", "style", "noscript"} and self._skip_depth > 0:
            self._skip_depth -= 1

    def handle_data(self, data: str) -> None:
        if self._skip_depth == 0 and data.strip():
            self.text_parts.append(data.strip())


def _decode_base64url(data: str) -> str:
    padded = data + "=" * (-len(data) % 4)
    try:
        return base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8", errors="replace")
    except Exception:
        return ""


@dataclass(frozen=True, slots=True)
class GmailMessageSummary:
    """User-selectable email summary without storing bodies."""

    message_id: str
    thread_id: str | None
    subject: str
    sender: str
    date: str | None
    snippet: str


@dataclass(frozen=True, slots=True)
class GmailFetchedMessage:
    """Full parsed Gmail message payload kept strictly in memory during analysis."""

    message_id: str
    subject: str
    sender_email: str | None
    reply_to_email: str | None
    raw_headers: str
    body_text: str
    extracted_links: list[str] = field(default_factory=list)
    attachments: list[EmailAttachmentMetaDTO] = field(default_factory=list)


class GmailReadOnlyClient:
    """Official read-only Gmail REST client (never modifies, sends, deletes, or downloads attachments)."""

    def __init__(
        self,
        *,
        timeout_seconds: float = 8.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._timeout = timeout_seconds
        self._transport = transport

    async def list_messages(
        self,
        access_token: str,
        *,
        max_results: int = 10,
        query: str | None = None,
    ) -> list[GmailMessageSummary]:
        """List recent user messages (metadata only) for explicit user selection."""
        safe_limit = max(1, min(max_results, 20))
        params: dict[str, str | int] = {"maxResults": safe_limit}
        if query and query.strip():
            params["q"] = query.strip()[:200]

        async with httpx.AsyncClient(
            transport=self._transport,
            timeout=httpx.Timeout(self._timeout),
        ) as client:
            list_resp = await client.get(
                f"{_GMAIL_API_BASE}/messages",
                params=params,
                headers={"Authorization": f"Bearer {access_token}"},
            )
            if list_resp.status_code == 401:
                raise OAuthFlowError("Gmail access token expired or unauthorized.")
            if list_resp.status_code != 200:
                raise OAuthFlowError(f"Gmail message list failed (HTTP {list_resp.status_code}).")

            raw_list = list_resp.json().get("messages", [])
            ids = [str(m["id"]) for m in raw_list if isinstance(m, dict) and m.get("id")][:safe_limit]
            if not ids:
                return []

            summaries = await asyncio.gather(
                *(self._fetch_metadata(client, access_token, msg_id) for msg_id in ids)
            )
            return [s for s in summaries if s is not None]

    async def _fetch_metadata(
        self,
        client: httpx.AsyncClient,
        access_token: str,
        message_id: str,
    ) -> GmailMessageSummary | None:
        resp = await client.get(
            f"{_GMAIL_API_BASE}/messages/{message_id}",
            params=[
                ("format", "metadata"),
                ("metadataHeaders", "From"),
                ("metadataHeaders", "Subject"),
                ("metadataHeaders", "Date"),
            ],
            headers={"Authorization": f"Bearer {access_token}"},
        )
        if resp.status_code != 200:
            return None
        data = resp.json()
        headers = {
            str(h.get("name", "")).lower(): str(h.get("value", ""))
            for h in data.get("payload", {}).get("headers", [])
            if isinstance(h, dict)
        }
        return GmailMessageSummary(
            message_id=str(data.get("id", message_id)),
            thread_id=data.get("threadId"),
            subject=headers.get("subject", "(No subject)"),
            sender=headers.get("from", "(Unknown sender)"),
            date=headers.get("date"),
            snippet=str(data.get("snippet", ""))[:240],
        )

    async def fetch_message(self, access_token: str, message_id: str) -> GmailFetchedMessage:
        """Retrieve a single user-selected Gmail message for analysis (no attachment download)."""
        async with httpx.AsyncClient(
            transport=self._transport,
            timeout=httpx.Timeout(self._timeout),
        ) as client:
            resp = await client.get(
                f"{_GMAIL_API_BASE}/messages/{message_id}",
                params={"format": "full"},
                headers={"Authorization": f"Bearer {access_token}"},
            )
        if resp.status_code == 401:
            raise OAuthFlowError("Gmail access token expired or unauthorized.")
        if resp.status_code == 404:
            raise OAuthFlowError("Selected Gmail message was not found.")
        if resp.status_code != 200:
            raise OAuthFlowError(f"Gmail message fetch failed (HTTP {resp.status_code}).")

        data = resp.json()
        payload = data.get("payload") or {}
        raw_header_list = payload.get("headers") or []

        header_lines: list[str] = []
        header_map: dict[str, str] = {}
        for item in raw_header_list:
            if not isinstance(item, dict):
                continue
            name = str(item.get("name", "")).strip()
            val = str(item.get("value", "")).strip()
            if name:
                header_lines.append(f"{name}: {val}")
                if name.lower() not in header_map:
                    header_map[name.lower()] = val

        plain_parts: list[str] = []
        html_parts: list[str] = []
        attachments: list[EmailAttachmentMetaDTO] = []

        def walk_parts(node: dict[str, object]) -> None:
            mime = str(node.get("mimeType") or "").lower()
            filename = str(node.get("filename") or "").strip()
            body = node.get("body") if isinstance(node.get("body"), dict) else {}

            if filename:
                size_val = body.get("size") if isinstance(body, dict) else None
                attachments.append(
                    EmailAttachmentMetaDTO(
                        filename=filename[:255],
                        mime_type=mime[:128] or None,
                        size_bytes=int(size_val) if isinstance(size_val, int) and size_val >= 0 else None,
                    )
                )

            if isinstance(body, dict) and isinstance(body.get("data"), str) and not filename:
                decoded = _decode_base64url(body["data"])
                if mime == "text/plain":
                    plain_parts.append(decoded)
                elif mime == "text/html":
                    html_parts.append(decoded)

            sub_parts = node.get("parts")
            if isinstance(sub_parts, list):
                for child in sub_parts:
                    if isinstance(child, dict):
                        walk_parts(child)

        if isinstance(payload, dict):
            walk_parts(payload)

        extracted_links: list[str] = []
        body_text = "\n".join(p.strip() for p in plain_parts if p.strip())

        if html_parts:
            parser = _SafeHtmlTextAndLinkExtractor()
            parser.feed("\n".join(html_parts))
            parser.close()
            for href in parser.links:
                if href not in extracted_links:
                    extracted_links.append(href)
            if not body_text:
                body_text = "\n".join(parser.text_parts)

        if not body_text:
            body_text = str(data.get("snippet") or "")

        for url_match in _URL_RE.findall(body_text):
            cleaned = url_match.rstrip(".,;:!?)")
            if cleaned not in extracted_links:
                extracted_links.append(cleaned)

        return GmailFetchedMessage(
            message_id=str(data.get("id", message_id)),
            subject=header_map.get("subject", "(No subject)"),
            sender_email=header_map.get("from"),
            reply_to_email=header_map.get("reply-to"),
            raw_headers="\n".join(header_lines)[:32_000],
            body_text=body_text[:50_000],
            extracted_links=extracted_links[:50],
            attachments=attachments[:20],
        )
