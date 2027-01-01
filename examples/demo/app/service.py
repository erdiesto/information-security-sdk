"""A small example application for the local assessment."""


def display_name(profile: dict) -> str:
    return str(profile.get("name", "Guest"))[:80]
