

def match_iocs(events, indicators):
    findings = []
    for event in events:
        event_hash = event.get("SHA-256")
        UtcTime = event.get("UtcTime")
        EventID = event.get("EventID")
        Image = event.get("Image")
        ParentImage = event.get("ParentImage")
        CommandLine = event.get("CommandLine")
        if event_hash:
            event_hash = event_hash.lower()
        for indicator in indicators:
            indicator_hash = indicator.get("value") 
            if indicator_hash:
                indicator_hash = indicator_hash.lower()
                if indicator.get("type") == "sha256" and event_hash == indicator_hash:
                    findings.append({
                        "indicator_id":indicator["indicator_id"],
                        "Computer": event["Computer"],
                        "indicator_type": indicator["type"],
                        "matched_value": indicator["value"],
                        "EventID": EventID,
                        "UtcTime": UtcTime,
                        "Image": Image,
                        "ParentImage": ParentImage,
                        "CommandLine": CommandLine
                        })

    return findings