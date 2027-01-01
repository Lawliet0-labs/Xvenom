"""xvenom: browser-confirmed XSS assessment for bug bounty hunters."""

__version__ = "0.1.4"

AUTHOR = "lawliet"
AUTHOR_GITHUB = "github.com/Lawliet0-labs"
AUTHOR_LINKEDIN = "linkedin.com/in/ashwnthh"

# What this release covers. Repeated in every result header so that
# "no findings" is never read as "no XSS".
COVERAGE = {
    "reflected": "query string, form and JSON body parameters in server-rendered HTML; browser-confirmed",
    "stored": None,  # not in v0.1
    "dom": None,  # not in v0.1
}
RELEASE = "v0.1"
