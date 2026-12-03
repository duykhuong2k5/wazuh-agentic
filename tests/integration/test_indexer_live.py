from agentic_soc.config import get_settings
from agentic_soc.clients.indexer import IndexerClient

s = get_settings()
print(f"Indexer URL: {s.indexer_url}")

client = IndexerClient(
    base_url=s.indexer_url,
    user=s.indexer_user,
    password=s.indexer_password,
    verify_tls=s.indexer_verify_tls,
)


any_alerts = client.search_alerts(hours=24 * 30, size=5)
print(f"\n[1] Cảnh báo bất kỳ trong 30 ngày: tìm thấy {len(any_alerts)}")
for a in any_alerts[:3]:
    rule = a.get("rule", {})
    agent = a.get("agent", {})
    print(f"    - rule {rule.get('id')} (level {rule.get('level')}) "
          f"trên agent {agent.get('name')}: {rule.get('description', '')[:60]}")


ssh = client.search_alerts(rule_id="5712", hours=24 * 30, size=5)
print(f"\n[2] Cảnh báo rule 5712 (SSH brute-force): tìm thấy {len(ssh)}")


by_agent = client.search_alerts(agent_id="000", hours=24 * 30, size=5)
print(f"\n[3] Cảnh báo của agent 000: tìm thấy {len(by_agent)}")

print("\n=> Nếu [1] ra số > 0, tool search_alerts gọi Indexer thành công.")
