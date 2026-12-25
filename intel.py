"""
intel.py - the public reference services.

These are NOT the customer. They hold no customer data, and a request
to one changes nothing. They know things ABOUT the customer, which is
why they are worth asking.

They live on their own list in scope.json, and the reason recorded
against every request says whether we touched the customer or read a
reference service. Mixing the two would make that reason useless.

Every entry is free and needs no key, which is the whole reason this
file exists. Every entry carries the reason it is there, so a human
reading scope.json can judge it instead of taking it on trust.

This is a starting list. A human may add to it or take from it, and
whatever is in here is exactly what the Gate will allow, because the
Gate reads the scope file and nothing else.
"""


INTEL_SERVICES = (
    ("crt.sh",
     "certificate transparency: every certificate ever issued for a "
     "domain, which names hosts nobody guessed"),

    ("web.archive.org",
     "the Wayback Machine: what the site used to answer, which is how "
     "an old page that is gone now can still be read"),

    ("nvd.nist.gov",
     "the US national vulnerability database: the published record of "
     "what is known to be wrong with a piece of software"),

    ("www.cisa.gov",
     "US advisories, including the list of vulnerabilities actually "
     "seen being exploited in the wild rather than only described"),

    ("hstspreload.org",
     "whether a domain is on the browser HSTS preload list, which is a "
     "fact about how hard the domain forces HTTPS"),
)


def intel_hosts():
    """
    The intel hosts, lower cased and sorted.

    Sorted so the scope file is byte-identical run to run for the same
    inputs, which makes it possible to compare two runs by hand.
    """
    return sorted({host.lower().strip() for host, _ in INTEL_SERVICES})


def reasons():
    """
    Every service with the reason it is on the list.

    Printed into the report so a customer can see what the platform is
    asking somebody else about, and why.
    """
    return [(host, reason) for host, reason in INTEL_SERVICES]
