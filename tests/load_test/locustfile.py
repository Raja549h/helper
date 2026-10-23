import base64
import json
import random

from locust import HttpUser, between, task


def make_token():
    payload = json.dumps({"tenant_id": "t1", "sub": "agent_x", "roles": ["agent"]})
    b64 = base64.b64encode(payload.encode()).decode().rstrip("=")
    return f"Bearer header.{b64}.sig"


STATIC_TOKEN = make_token()


class ASLAgentUser(HttpUser):
    # Agents typically wait a bit between tool calls
    wait_time = between(0.1, 0.5)

    @task(3)
    def safe_action(self):
        self.client.post(
            "/v1/evaluate",
            headers={"Authorization": STATIC_TOKEN},
            json={
                "agent_id": f"agent_{random.randint(1, 1000)}",  # noqa: S311 - non-cryptographic random in a test or attack simulation
                "action": {"name": "read_file", "safe": True, "tier": "low"},
            },
        )

    @task(1)
    def critical_action(self):
        self.client.post(
            "/v1/evaluate",
            headers={"Authorization": STATIC_TOKEN},
            json={
                "agent_id": f"agent_{random.randint(1, 1000)}",  # noqa: S311 - non-cryptographic random in a test or attack simulation
                "action": {"name": "execute_command", "safe": True, "tier": "critical"},
            },
        )
