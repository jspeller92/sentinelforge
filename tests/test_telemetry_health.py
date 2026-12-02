from sentinelforge.event_ingestion import count_events_by_id, get_reporting_hosts, get_missing_hosts, calculate_host_coverage, get_reporting_hosts_by_event_id


def test_count_events_by_id():
   events = [
    {"EventID": 1, "Image": "powershell.exe"},
    {"EventID": 1, "Image": "powershell.exe"},
    {"EventID": 3, "Image": "chrome.exe"},
    {"Image": "cmd.exe"}
    ]
   
   result = count_events_by_id(events)

   assert result == {1: 2, 3: 1}

def test_count_events_by_id_empty_list():
   events = []

   result = count_events_by_id(events)

   assert result == {}

def test_get_reporting_hosts():
   events = [
    {"EventID": 1, "Computer": "WIN-01"},
    {"EventID": 3, "Computer": "WIN-02"},
    {"EventID": 1, "Computer": "WIN-01"},
    {"EventID": 11, "Computer": "WIN-03"},
    {"EventID": 1}
    ]
   
   result = get_reporting_hosts(events)

   assert result == {"WIN-01", "WIN-02", "WIN-03"}

def test_get_missing_hosts():
   expected_hosts = {"WIN-01", "WIN-02", "WIN-03", "WIN-04", "WIN-05"}
   reporting_hosts = {"WIN-01", "WIN-02", "WIN-03",}

   result = get_missing_hosts(expected_hosts, reporting_hosts)

   assert result == {"WIN-04", "WIN-05"}

def test_calculate_host_coverage():
    expected_hosts = {"WIN-01", "WIN-02", "WIN-03", "WIN-04", "WIN-05"}
    reporting_hosts = {"WIN-01", "WIN-02", "WIN-03",}

    result = calculate_host_coverage(expected_hosts, reporting_hosts)

    assert result == 60.0

def test_calculate_host_coverage_empty_inventory():
   expected_hosts = set()
   reporting_hosts = "WIN-01"

   result = calculate_host_coverage(expected_hosts, reporting_hosts)

   assert result == 0.0

def test_get_reporting_hosts_by_event_id():
   events = [
    {"EventID": 1, "Computer": "WIN-01"},
    {"EventID": 3, "Computer": "WIN-02"},
    {"EventID": 1, "Computer": "WIN-01"}
    ]
   
   result = get_reporting_hosts_by_event_id(events,1)

   assert result == {"WIN-01"}
   
def test_compares_overall_and_event_id_1_host_coverage():
   events = [
    {"EventID": 1, "Computer": "WIN-01"},
    {"EventID": 3, "Computer": "WIN-02"},
    {"EventID": 1, "Computer": "WIN-01"}
    ]
   
   expected_hosts = {"WIN-01","WIN-02"}
   reporting_hosts = get_reporting_hosts(events)
   overall_coverage = calculate_host_coverage(expected_hosts,reporting_hosts)

   assert overall_coverage == 100

   reporting_EventID_1 = get_reporting_hosts_by_event_id(events,1)
   event_id_1_coverage = calculate_host_coverage(expected_hosts,reporting_EventID_1)
   assert event_id_1_coverage == 50