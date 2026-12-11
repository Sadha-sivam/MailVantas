"""Tests for tenant-isolated Gmail OAuth, token protection and read-only sync."""
import base64
import os
import unittest
from urllib.parse import urlparse, parse_qs

from apps.agents.ingestion.gmail_oauth import GmailOAuthConnector, GmailConnectorError


class FakeStorage:
    def __init__(self):
        self.values = {}
        self.gmail_messages = {}

    def get_setting(self, tenant_id, key):
        return self.values.get((tenant_id, key))

    def set_setting(self, tenant_id, key, value):
        self.values[(tenant_id, key)] = value

    def list_settings_by_key(self, key):
        return [(tenant_id, value) for (tenant_id, setting_key), value in self.values.items()
                if setting_key == key]

    def claim_gmail_message(self, tenant_id, mailbox_id, message_id, stale_after_seconds=600):
        key = (tenant_id, mailbox_id, message_id)
        row = self.gmail_messages.get(key)
        if row and row["status"] in {"INGESTED", "IGNORED", "PENDING"}:
            return False
        self.gmail_messages[key] = {"status": "PENDING", "incident_id": None}
        return True

    def get_gmail_message_status(self, tenant_id, mailbox_id, message_id):
        row = self.gmail_messages.get((tenant_id, mailbox_id, message_id))
        return row["status"] if row else None

    def finish_gmail_message(self, tenant_id, mailbox_id, message_id, status, incident_id=None):
        self.gmail_messages[(tenant_id, mailbox_id, message_id)] = {"status": status, "incident_id": incident_id}

    def fail_gmail_message(self, tenant_id, mailbox_id, message_id):
        self.gmail_messages[(tenant_id, mailbox_id, message_id)] = {"status": "FAILED", "incident_id": None}

    def count_gmail_messages(self, tenant_id, mailbox_id):
        return sum(1 for (t, m, _), row in self.gmail_messages.items()
                   if t == tenant_id and m == mailbox_id and row["status"] in {"INGESTED", "IGNORED"})


class FakeResponse:
    def __init__(self, status_code=200, data=None):
        self.status_code = status_code
        self._data = data or {}

    def json(self):
        return self._data


class FakeHTTP:
    def __init__(self):
        self.calls = []
        self.history_messages = []
        self.history_id = "100"
        self.revoke_status = 200
        self.history_status = 200
        self.message_labels = {}
        self.next_page_token = None
        self.list_message_ids = None

    def post(self, url, data=None, params=None, timeout=None):
        self.calls.append(("POST", url, data, params))
        if url.endswith("/token") and data and data.get("grant_type") == "authorization_code":
            return FakeResponse(data={"access_token": "access-secret", "refresh_token": "refresh-secret", "expires_in": 3600})
        if url.endswith("/token") and data and data.get("grant_type") == "refresh_token":
            return FakeResponse(data={"access_token": "refreshed-access", "expires_in": 3600})
        if url.endswith("/revoke"):
            return FakeResponse(status_code=self.revoke_status)
        return FakeResponse()

    def get(self, url, headers=None, params=None, timeout=None):
        self.calls.append(("GET", url, headers, params))
        if url.endswith("/users/me/profile"):
            return FakeResponse(data={"emailAddress": "analyst@example.com", "historyId": self.history_id})
        if url.endswith("/users/me/history"):
            if self.history_status != 200:
                return FakeResponse(status_code=self.history_status)
            added = [{"message": {"id": mid, "threadId": "thread-" + mid}}
                     for mid in self.history_messages]
            self.history_messages = []
            return FakeResponse(data={"historyId": self.history_id, "history": [
                {"id": self.history_id, "messagesAdded": added}
            ] if added else []})
        if url.endswith("/users/me/messages"):
            ids = self.list_message_ids or ["msg-1", "msg-2"]
            messages = [{"id": message_id, "threadId": "thread-" + message_id} for message_id in ids]
            data = {"messages": messages[:(params or {}).get("maxResults", 25)]}
            if self.next_page_token:
                data["nextPageToken"] = self.next_page_token
            return FakeResponse(data=data)
        if url.endswith("/msg-1"):
            raw = base64.urlsafe_b64encode(
                b"From: a@example.com\\r\\nTo: b@example.com\\r\\nSubject: Test\\r\\n\\r\\nHello"
            ).decode().rstrip("=")
            return FakeResponse(data={
                "id": "msg-1",
                "threadId": "thread-msg-1",
                "labelIds": self.message_labels.get(
                    "msg-1", ["INBOX", "CATEGORY_PERSONAL"]
                ),
                "raw": raw,
            })
        if "/users/me/messages/" in url:
            message_id = url.rsplit("/", 1)[-1]
            raw = (f"From: {message_id}@example.com\\r\\nTo: analyst@example.com\\r\\n"
                   f"Subject: {message_id}\\r\\n\\r\\nMessage body {message_id}").encode()
            return FakeResponse(data={
                "id": message_id,
                "threadId": "thread-" + message_id,
                "labelIds": self.message_labels.get(
                    message_id, ["INBOX", "CATEGORY_PERSONAL"]
                ),
                "raw": base64.urlsafe_b64encode(raw).decode().rstrip("="),
            })
        return FakeResponse()

class FakeIncident:
    def __init__(self, incident_id):
        self.incident_id = incident_id


class FakeIngestion:
    def __init__(self):
        self.calls = []
        self.fail_message_ids = set()

    def ingest_email(self, **kwargs):
        self.calls.append(kwargs)
        if kwargs["message_id"] in self.fail_message_ids:
            self.fail_message_ids.remove(kwargs["message_id"])
            raise RuntimeError("simulated transient ingestion failure")
        return FakeIncident("INC-" + kwargs["message_id"])


class TestGmailOAuthConnector(unittest.TestCase):
    def setUp(self):
        self.old_env = {key: os.environ.get(key) for key in (
            "MAILVANTAS_ENV", "GOOGLE_CLIENT_ID", "GOOGLE_CLIENT_SECRET",
            "GMAIL_REDIRECT_URI", "MAILVANTAS_TOKEN_ENCRYPTION_KEY")}
        os.environ["MAILVANTAS_ENV"] = "test"
        os.environ["GOOGLE_CLIENT_ID"] = "client-id"
        os.environ["GOOGLE_CLIENT_SECRET"] = "client-secret"
        os.environ["GMAIL_REDIRECT_URI"] = "http://localhost:8000/api/v1/mailboxes/gmail/callback"
        os.environ["MAILVANTAS_TOKEN_ENCRYPTION_KEY"] = base64.urlsafe_b64encode(b"K" * 32).decode().rstrip("=")
        self.storage = FakeStorage()
        self.ingestion = FakeIngestion()
        self.http = FakeHTTP()
        self.connector = GmailOAuthConnector(self.storage, self.ingestion, self.http)

    def tearDown(self):
        for key, value in self.old_env.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value

    def _connect(self):
        result = self.connector.create_authorization("tenant-a", "analyst-a")
        query = parse_qs(urlparse(result["authorization_url"]).query)
        self.assertIn("gmail.readonly", query["scope"][0])
        self.connector.complete_authorization("auth-code", query["state"][0])
        return query["state"][0]

    def test_manual_reanalysis_fetches_specific_message_without_sync_deduplication(self):
        self._connect()
        incident = self.connector.reanalyze_message(
            "tenant-a", "analyst@example.com", "msg-1"
        )
        self.assertEqual(incident.incident_id, "INC-msg-1")
        self.assertEqual(len(self.ingestion.calls), 1)
        call = self.ingestion.calls[0]
        self.assertEqual(call["ingestion_source"], "manual_reanalysis")
        self.assertEqual(call["provider"], "gmail")
        self.assertEqual(call["mailbox_id"], "analyst@example.com")
        self.assertEqual(call["message_id"], "msg-1")
        # A manual re-run must not change the mailbox's normal sync dedupe state.
        self.assertEqual(self.connector._load_tokens("tenant-a").get("processed_ids"), [])

    def test_manual_reanalysis_rejects_a_different_mailbox(self):
        self._connect()
        with self.assertRaisesRegex(GmailConnectorError, "does not match"):
            self.connector.reanalyze_message(
                "tenant-a", "other@example.com", "msg-1"
            )
        self.assertEqual(self.ingestion.calls, [])

    def test_authorization_persists_only_encrypted_tokens(self):
        self._connect()
        envelope = self.storage.get_setting("tenant-a", "gmail_oauth_tokens_v1")
        self.assertEqual(envelope["version"], "1")
        self.assertNotIn("refresh-secret", str(envelope))
        self.assertEqual(self.connector.mailbox_status("tenant-a")["email_address"], "analyst@example.com")

    def test_oauth_state_is_single_use(self):
        state = self._connect()
        with self.assertRaises(GmailConnectorError):
            self.connector.complete_authorization("another-code", state)

    def test_sync_submits_raw_messages_to_shared_ingestion(self):
        self._connect()
        result = self.connector.sync_mailbox("tenant-a", max_results=10)
        self.assertEqual(result["ingested"], 2)
        self.assertEqual(len(self.ingestion.calls), 2)
        self.assertEqual(self.ingestion.calls[0]["provider"], "gmail")
        self.assertEqual(self.ingestion.calls[0]["tenant_id"], "tenant-a")
        self.assertEqual(self.ingestion.calls[0]["ingestion_source"], "mailbox_sync")
        second = self.connector.sync_mailbox("tenant-a", max_results=10)
        self.assertEqual(second["mode"], "INCREMENTAL")
        self.assertEqual(second["ingested"], 0)
        self.assertEqual(self.connector._load_tokens("tenant-a")["history_id"], "100")

    def test_initial_sync_uses_latest_inbox_query_without_date_cutoff(self):
        self._connect()
        result = self.connector.sync_mailbox("tenant-a", max_results=100)
        self.assertEqual(result["mode"], "INITIAL")
        list_call = next(call for call in self.http.calls
                         if call[0] == "GET" and call[1].endswith("/users/me/messages"))
        self.assertEqual(list_call[3]["maxResults"], 100)
        self.assertEqual(list_call[3]["q"], "in:inbox category:primary")
        self.assertNotIn("newer_than", list_call[3]["q"])

    def test_expired_history_cursor_falls_back_to_latest_100(self):
        self._connect()
        self.connector.sync_mailbox("tenant-a", max_results=100)
        self.http.history_status = 404
        self.http.history_id = "200"
        result = self.connector.sync_mailbox("tenant-a")
        self.assertEqual(result["mode"], "INITIAL")
        self.assertEqual(result["ingested"], 0)
        self.assertEqual(self.connector._load_tokens("tenant-a")["history_id"], "200")

    def test_history_sync_queues_failed_message_and_processes_later_events(self):
        self._connect()
        self.connector.sync_mailbox("tenant-a", max_results=100)
        self.ingestion.fail_message_ids = {"history-fails-once"}
        self.http.history_id = "102"
        self.http.history_messages = ["history-fails-once", "history-succeeds"]
        result = self.connector.sync_mailbox("tenant-a")
        self.assertEqual(result["mode"], "INCREMENTAL")
        self.assertEqual(result["ingested"], 1)
        self.assertEqual(result["failed"], 1)
        self.assertEqual(self.connector._load_tokens("tenant-a")["history_id"], "102")
        self.assertEqual(
            self.connector._load_tokens("tenant-a")["gmail_pending_message_ids"],
            ["history-fails-once"],
        )
        retried = self.connector.sync_mailbox("tenant-a")
        self.assertEqual(retried["pending_messages"], 0)
        self.assertEqual(sum(call["message_id"] == "history-succeeds" for call in self.ingestion.calls), 1)

    def test_history_api_ingests_new_inbox_messages_once(self):
        self._connect()
        self.connector.sync_mailbox("tenant-a", max_results=100)
        self.http.history_id = "101"
        self.http.history_messages = ["msg-live-1"]
        incremental = self.connector.sync_mailbox("tenant-a")
        self.assertEqual(incremental["mode"], "INCREMENTAL")
        self.assertEqual(incremental["ingested"], 1)
        self.assertEqual(self.ingestion.calls[-1]["message_id"], "msg-live-1")
        self.assertEqual(self.connector._load_tokens("tenant-a")["history_id"], "101")
        replay = self.connector.sync_mailbox("tenant-a")
        self.assertEqual(replay["ingested"], 0)



    def test_initial_import_processes_all_100_even_if_one_message_fails(self):
        self._connect()
        self.http.list_message_ids = [f"message-{i:03d}" for i in range(100)]
        self.ingestion.fail_message_ids = {"message-035"}

        first = self.connector.sync_mailbox("tenant-a", max_results=100)
        self.assertEqual(first["listed"], 100)
        self.assertEqual(first["ingested"], 99)
        self.assertEqual(first["failed"], 1)
        self.assertFalse(first["complete"])
        self.assertEqual(len(self.ingestion.calls), 100)
        tokens = self.connector._load_tokens("tenant-a")
        self.assertFalse(tokens["inbox_backfill_complete"])
        self.assertEqual(tokens["gmail_pending_message_ids"], ["message-035"])

        second = self.connector.sync_mailbox("tenant-a", max_results=100)
        self.assertEqual(second["pending_messages"], 0)
        self.assertEqual(self.connector._load_tokens("tenant-a")["inbox_backfill_complete"], True)
        self.assertEqual(len(self.ingestion.calls), 101)
        self.assertEqual(sum(row["message_id"] == "message-035" for row in self.ingestion.calls), 2)

    def test_primary_backfill_does_not_follow_older_pages(self):
        self._connect()
        self.http.next_page_token = "older-page-token"
        result = self.connector.sync_mailbox("tenant-a", max_results=100)
        self.assertTrue(result["complete"])
        self.assertFalse(result["has_more"])
        list_call = next(call for call in self.http.calls
                         if call[0] == "GET" and call[1].endswith("/users/me/messages"))
        self.assertNotIn("pageToken", list_call[3])
        self.assertEqual(list_call[3]["q"], "in:inbox category:primary")

    def test_non_primary_inbox_message_is_ignored(self):
        self._connect()
        self.http.message_labels["msg-2"] = ["INBOX", "CATEGORY_PROMOTIONS"]
        result = self.connector.sync_mailbox("tenant-a", max_results=100)
        self.assertEqual(result["ingested"], 1)
        self.assertEqual(len(self.ingestion.calls), 1)
        self.assertEqual(self.ingestion.calls[0]["message_id"], "msg-1")
        row = self.storage.gmail_messages[("tenant-a", "analyst@example.com", "msg-2")]
        self.assertEqual(row["status"], "IGNORED")

    def test_pending_message_is_queued_and_retried_without_blocking_sync(self):
        self._connect()
        self.storage.gmail_messages[
            ("tenant-a", "analyst@example.com", "msg-1")
        ] = {"status": "PENDING", "incident_id": None}

        first = self.connector.sync_mailbox("tenant-a", max_results=100)
        self.assertEqual(first["ingested"], 1)
        self.assertEqual(first["pending_messages"], 1)
        self.assertEqual(
            self.connector._load_tokens("tenant-a")["gmail_pending_message_ids"],
            ["msg-1"],
        )

        self.storage.fail_gmail_message("tenant-a", "analyst@example.com", "msg-1")
        second = self.connector.sync_mailbox("tenant-a", max_results=100)
        self.assertEqual(second["pending_messages"], 0)
        self.assertIn("msg-1", [call["message_id"] for call in self.ingestion.calls])
        self.assertEqual(
            self.connector._load_tokens("tenant-a")["gmail_pending_message_ids"], []
        )

    def test_connected_tenants_are_discovered_for_monitor_worker(self):
        self._connect()
        self.assertEqual(self.connector.connected_tenants(), ["tenant-a"])

    def test_tenant_cannot_read_another_tenants_mailbox(self):
        self._connect()
        with self.assertRaises(GmailConnectorError):
            self.connector.sync_mailbox("tenant-b")

    def test_expired_access_token_is_refreshed_before_sync(self):
        self._connect()
        tokens = self.connector._load_tokens("tenant-a")
        tokens["expires_at"] = 0
        self.connector._save_tokens("tenant-a", tokens)
        result = self.connector.sync_mailbox("tenant-a", max_results=1)
        self.assertEqual(result["ingested"], 1)
        self.assertTrue(any(call[0] == "POST" and call[1].endswith("/token") and
                            call[2].get("grant_type") == "refresh_token" for call in self.http.calls))

    def test_failed_disconnect_retains_encrypted_revocation_for_retry(self):
        self._connect()
        self.http.revoke_status = 503
        self.assertTrue(self.connector.disconnect("tenant-a"))
        self.assertEqual(self.connector.mailbox_status("tenant-a")["status"], "NOT_CONNECTED")
        self.assertTrue(self.connector.mailbox_status("tenant-a")["revocation_pending"])
        pending_envelope = self.storage.get_setting("tenant-a", "gmail_oauth_revocation_pending_v1")
        self.assertNotIn("refresh-secret", str(pending_envelope))
        self.http.revoke_status = 200
        result = self.connector.retry_pending_revocations()
        self.assertEqual(result, {"pending": 0, "revoked": 1})
        self.assertFalse(self.connector.mailbox_status("tenant-a")["revocation_pending"])

    def test_invalid_encryption_key_is_rejected_before_oauth_redirect(self):
        os.environ["MAILVANTAS_TOKEN_ENCRYPTION_KEY"] = "not-a-32-byte-key"
        with self.assertRaises(GmailConnectorError):
            self.connector.create_authorization("tenant-a", "analyst-a")

    def test_invalid_sync_limit_is_rejected(self):
        with self.assertRaises(GmailConnectorError):
            self.connector.sync_mailbox("tenant-a", max_results=101)


if __name__ == "__main__":
    unittest.main()
