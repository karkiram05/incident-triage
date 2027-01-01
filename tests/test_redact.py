import json

from incident_triage.redact import Redactor


def test_emails_and_public_ips_get_stable_placeholders():
    r = Redactor()
    out = r.text("s123@uni.example.org from 8.8.4.4 then s123@uni.example.org from 8.8.4.4")
    assert out == "user1@example.com from 203.0.113.1 then user1@example.com from 203.0.113.1"


def test_private_addresses_are_kept_as_evidence():
    r = Redactor()
    assert r.text("10.0.0.4 and 192.168.1.20 and 127.0.0.1") == "10.0.0.4 and 192.168.1.20 and 127.0.0.1"


def test_subscription_ids_in_resource_ids_are_masked():
    r = Redactor()
    rid = "/subscriptions/3F2A9C1E-5B7D-4E8A-9C21-7D4E5F6A8B90/resourceGroups/rg-lab"
    assert r.text(rid) == "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-lab"


def test_tenant_ids_are_masked_inside_json():
    r = Redactor()
    out = r.rows([{"Entities": '[{"TenantId":"9d1b7c2e-4f3a-4b5c-8e6d-0a1b2c3d4e5f"}]'}])
    assert "9d1b7c2e" not in str(out)


def test_rows_round_trip_as_json():
    r = Redactor()
    rows = [{"Caller": "ram@uni.example.org", "Count": 3, "Nested": {"ip": "8.8.8.8"}}]
    assert r.rows(rows) == [{"Caller": "user1@example.com", "Count": 3, "Nested": {"ip": "203.0.113.1"}}]


def test_cloud_account_split_into_name_and_upn_suffix_is_masked():
    entities = '[{"$id":"3","Name":"s123456","UPNSuffix":"uni.example.org","Type":"account","AccountName":"s123456"}]'
    out = Redactor().rows([{"Entities": entities}])
    text = str(out)
    assert "s123456" not in text and "uni.example.org" not in text
    assert '"Name":"user1"' in out[0]["Entities"] and '"UPNSuffix":"example.com"' in out[0]["Entities"]


def test_masking_the_local_part_leaves_longer_words_alone():
    r = Redactor()
    out = r.text("ram@uni.example.org ram rampage")
    assert out == "user1@example.com user1 rampage"


def test_net_user_passwords_are_masked_once():
    r = Redactor()
    once = r.text('net user /add "lab" "Secret1" & net user svc Passw0rd /add')
    assert once == 'net user /add "lab" <password hidden> & net user svc <password hidden> /add'
    assert r.text(once) == once


def test_passwords_inside_json_strings_are_masked():
    rows = [{"CommandLine": 'net user /add "lab" "Secret1"',
             "Entities": '[{"Type":"process","CommandLine":"net user /add \\"lab\\" \\"Secret1\\""}]'}]
    out = Redactor().rows(rows)
    assert "Secret1" not in json.dumps(out)
