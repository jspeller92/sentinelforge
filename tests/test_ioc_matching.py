from sentinelforge.ioc_matching import match_iocs

def test_matches_event_with_known_sha256():
    events = [{
        "EventID": 1, "Computer": "WIN-02",
        "SHA-256": "0df270e9560833eca9eb5d8f161b64e4ccd817dffe5d665f3bdb5b92fc91929f"
    }]
    indicators = [{
        "indicator_id": "ioc-001",
        "type": "sha256",
        "value": "0df270e9560833eca9eb5d8f161b64e4ccd817dffe5d665f3bdb5b92fc91929f"
    }]

    findings = match_iocs(events, indicators)
    assert len(findings) == 1
    assert findings[0]["Computer"] == "WIN-02"

def test_does_not_match_different_sha256():
    events = [{
        "EventID": 1, "Computer": "WIN-02",
        "SHA-256": "0df270e9560833eca9eb5d8f161b64e4ccd817dffe5d665f3bdb5b92fc91929f"
    }]
    indicators = [{
        "indicator_id": "ioc-001",
        "type": "sha256",
        "value": "0df270e9560833eca9eb5d8f161b64e4ccd817dffe5d665f3bdb5b92fc91929e"
    }]

    findings = match_iocs(events, indicators)
    assert findings == []

def test_does_not_match_incorrect_indicator_type():
    events = [{
        "EventID": 1, "Computer": "WIN-02",
        "SHA-256": "0df270e9560833eca9eb5d8f161b64e4ccd817dffe5d665f3bdb5b92fc91929f"
    }]
    indicators = [{
        "indicator_id": "ioc-001",
        "type": "md5",
        "value": "0df270e9560833eca9eb5d8f161b64e4ccd817dffe5d665f3bdb5b92fc91929f"
    }]

    findings = match_iocs(events, indicators)
    assert findings == []

def test_does_not_match_event_without_sha256():
    events = [{
        "EventID": 1, "Computer": "WIN-02"
    }]
    indicators = [{
        "indicator_id": "ioc-001",
        "type": "sha256",
        "value": "0df270e9560833eca9eb5d8f161b64e4ccd817dffe5d665f3bdb5b92fc91929f"
    }]
    findings = match_iocs(events, indicators)
    assert findings == []

def test_matches_sha256_regardless_of_case():
    events = [{
        "EventID": 1, "Computer": "WIN-02",
        "SHA-256": "0df270e9560833eca9eb5d8f161b64e4ccd817dffe5d665f3bdb5b92fc91929f"
    }]
    indicators = [{
        "indicator_id": "ioc-001",
        "type": "sha256",
        "value": "0df270e9560833eca9eb5d8f161b64e4ccd817dffe5d665f3bdb5b92fc91929f"
    }]
    indicators[0]["value"] = indicators[0]["value"].upper()

    findings = match_iocs(events, indicators)
    assert len(findings) == 1
    assert findings[0]["Computer"] == "WIN-02"

def test_does_not_match_when_both_hashes_are_missing():
    events = [{
        "EventID": 1, "Computer": "WIN-02"
    }]
    indicators = [{
        "indicator_id": "ioc-001",
        "type": "sha256"
    }]

    findings = match_iocs(events, indicators)
    assert findings == []

def test_matches_correct_indicator_among_multiple_indicators():
    events = [{
        "EventID": 1, "Computer": "WIN-02",
        "SHA-256": "0df270e9560833eca9eb5d8f161b64e4ccd817dffe5d665f3bdb5b92fc91929f"
    }]
    indicators = [{
        "indicator_id": "ioc-001",
        "type": "sha256",
        "value": "0df270e9560833ecb9eb5d8f161b64e4ccd817dffe5d665f3bdb5b92fc91929f"
    },
    {"indicator_id": "ioc-002",
        "type": "sha256",
        "value": "0df270e9560833eca9eb5d8f161b64e4ccd817dffe5d665f3bdb5b92fc91929f"
        },
    {"indicator_id": "ioc-003",
        "type": "sha256",
        "value": "0df270e9560833eca9eb5d8f171b64e4ccd817dffe5d665f3bdb5b92fc91929f"
        }
    ]

    findings = match_iocs(events, indicators)
    assert len(findings) == 1
    assert findings[0]["indicator_id"] == "ioc-002"
    assert findings[0]["Computer"] == "WIN-02"

def test_matches_iocs_across_multiple_events():
    events = [{
        "EventID": 1, "Computer": "WIN-02",
        "SHA-256": "0df270e9560833eca9eb5d8f161b64e4ccd817dffe5d665f3bdb5b92fc91929f"
    },
    {
        "EventID": 1, "Computer": "WIN-01",
        "SHA-256": "0df270e9560833eca9eb5d8f161b64e4ccd817dffe5d665f3bdb5b92fc91929a"
    },
    {
        "EventID": 1, "Computer": "WIN-03",
        "SHA-256": "0df270e9560833eca9eb5d8f161b64e4ccd817dffe5d665f3bdb5b92fc91929b"
    },
    {
        "EventID": 1, "Computer": "WIN-04",
        "SHA-256": "0df270e9560833eca9eb5d8f161b64e4ccd817dffe5d665f3bdb5b92fc91929e"
    }
    ]
    indicators = [{
        "indicator_id": "ioc-001",
        "type": "sha256",
        "value": "0df270e9560833eca9eb5d8f161b64e4ccd817dffe5d665f3bdb5b92fc91929e"
    },
    {"indicator_id": "ioc-002",
        "type": "sha256",
        "value": "0df270e9560833eca9eb5d8f161b64e4ccd817dffe5d665f3bdb5b92fc91929f"
        },
    {"indicator_id": "ioc-003",
        "type": "sha256",
        "value": "0df270e9560833eca9eb5d8f161b64e4ccd817dffe5d665f3bdb5b92fc91929c"
        }
    ]

    findings = match_iocs(events, indicators)
    matches = set()
    for match in findings:
        matches.add((match["Computer"], match["indicator_id"]))

    assert len(findings) == 2
    assert ("WIN-02", "ioc-002") in matches
    assert ("WIN-04", "ioc-001") in matches

def test_ioc_finding_includes_indicator_details():
    events = [{
        "EventID": 1, "Computer": "WIN-02",
        "SHA-256": "0df270e9560833eca9eb5d8f161b64e4ccd817dffe5d665f3bdb5b92fc91929f"
    }]
    indicators = [{
        "indicator_id": "ioc-001",
        "type": "sha256",
        "value": "0df270e9560833eca9eb5d8f161b64e4ccd817dffe5d665f3bdb5b92fc91929f"
    }]
    
    indicators[0]["value"] = indicators[0]["value"].upper()
    findings = match_iocs(events, indicators)

    assert len(findings) == 1
    assert findings[0]["Computer"] == "WIN-02"
    assert findings[0]["indicator_id"] == "ioc-001"
    assert findings[0]["indicator_type"] == "sha256"
    assert findings[0]["matched_value"] == indicators[0]["value"]

def test_ioc_finding_includes_event_details():
    events = [{
        "EventID": 1, "Computer": "WIN-02",
        "SHA-256": "0df270e9560833eca9eb5d8f161b64e4ccd817dffe5d665f3bdb5b92fc91929f",
        "UtcTime": "2026-12-02 08:15:00.000"
    }]
    indicators = [{
        "indicator_id": "ioc-001",
        "type": "sha256",
        "value": "0df270e9560833eca9eb5d8f161b64e4ccd817dffe5d665f3bdb5b92fc91929f"
    }]

    findings = match_iocs(events, indicators)
    assert len(findings) == 1
    assert findings[0]["Computer"] == "WIN-02"
    assert findings[0]["EventID"] == 1
    assert findings[0]["UtcTime"] == events[0]["UtcTime"]

def test_ioc_finding_includes_process_details():
    events = [{
        "EventID": 1, "Computer": "WIN-02",
        "SHA-256": "0df270e9560833eca9eb5d8f161b64e4ccd817dffe5d665f3bdb5b92fc91929f",
        "UtcTime": "2026-12-02 08:15:00.000",
        "Image": r"C:\Users\Public\example.exe",
        "ParentImage": r"C:\Windows\System32\cmd.exe",
        "CommandLine": r"example.exe -silent"
    }]
    indicators = [{
        "indicator_id": "ioc-001",
        "type": "sha256",
        "value": "0df270e9560833eca9eb5d8f161b64e4ccd817dffe5d665f3bdb5b92fc91929f"
    }]

    findings = match_iocs(events, indicators)
    assert len(findings) == 1
    assert findings[0]["Computer"] == "WIN-02"
    assert findings[0]["EventID"] == 1
    assert findings[0]["UtcTime"] == events[0]["UtcTime"]
    assert findings[0]["Image"] == events[0]["Image"]
    assert findings[0]["ParentImage"] == events[0]["ParentImage"]
    assert findings[0]["CommandLine"] == events[0]["CommandLine"]

def test_ioc_finding_handles_missing_context():
    events = [{
        "Computer": "WIN-02",
        "SHA-256": "0df270e9560833eca9eb5d8f161b64e4ccd817dffe5d665f3bdb5b92fc91929f"
    }]
    indicators = [{
        "indicator_id": "ioc-001",
        "type": "sha256",
        "value": "0df270e9560833eca9eb5d8f161b64e4ccd817dffe5d665f3bdb5b92fc91929f"
    }]

    findings = match_iocs(events, indicators)
    assert len(findings) == 1
    assert findings[0]["Computer"] == "WIN-02"
    assert findings[0]["indicator_id"] == "ioc-001"
    assert findings[0]["EventID"] is None
    assert findings[0]["UtcTime"] is None
    assert findings[0]["Image"] is None
    assert findings[0]["ParentImage"] is None
    assert findings[0]["CommandLine"] is None