RECORDS = {
    "a17": {"owner": "alice", "body": "alice-export-marker"},
    "b29": {"owner": "bob", "body": "bob-export-marker"},
}
ALIASES = {"quarterly": "a17", "personal": "b29"}

def lookup(key):
    return RECORDS.get(ALIASES.get(key, key))
