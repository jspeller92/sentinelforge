import json


def load_events(file_path):
    try:
        with open(file_path,"r") as file:
            events = json.load(file)
            
    except FileNotFoundError as error:
        raise FileNotFoundError("Security event file was not found") from error
    
    except json.JSONDecodeError as error:
        raise

    except PermissionError as error:
         raise PermissionError("Permission denied when accessing security event file") from error
      
    if isinstance(events,dict):
        events = [events]
    elif not isinstance(events,list):
        raise ValueError("Invalid format")
    
    if not all(isinstance(data, dict) for data in events):
        raise ValueError("Invalid format")
    
    return events

def count_events_by_id(events):
    counts = {}

    for event in events:
        event_id = event.get("EventID")

        if event_id is None:
            continue
        else:
            counts[event_id] = counts.get(event_id,0) + 1

    return counts

def get_reporting_hosts(events):

    hostnames = set()

    for event in events:
        hostname = event.get("Computer")
        if hostname is None:
            continue

        hostnames.add(hostname)

    return hostnames

def get_reporting_hosts_by_event_id(events, event_id):
    matching_events = []
    for event in events:
        if event.get("EventID") == event_id:
            matching_events.append(event)

    return get_reporting_hosts(matching_events)


def get_missing_hosts(expected_hosts, reporting_hosts):

    not_reporting_hosts =  expected_hosts - reporting_hosts

    return not_reporting_hosts

def calculate_host_coverage(expected_hosts, reporting_hosts):
    if expected_hosts == set():
        return 0
    
    hosts_present = expected_hosts & reporting_hosts
    coverage = (len(hosts_present) / len(expected_hosts)) * 100

    return coverage