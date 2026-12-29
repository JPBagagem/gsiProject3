"""Save the candidate applications in candidates.json, highest stars first. See the selection rule in precision.md."""

import json
import subprocess
from pathlib import Path

EVAL = Path(__file__).resolve().parent
TOPICS = ["express", "expressjs", "self-hosted", "cli", "server"]
QUERY = """query($search: String!, $after: String) {
  search(query: $search, type: REPOSITORY, first: 100, after: $after) {
    pageInfo { endCursor }
    nodes { ... on Repository { nameWithOwner stargazerCount defaultBranchRef { target { oid } } } }
  }
}"""


def main() -> None:
    sample = json.loads((EVAL / "extraction-sample.json").read_text(encoding="utf-8"))
    seen = {"typicode/json-server", *(finding["app"].lower() for finding in sample)}
    found = {}
    for topic in TOPICS:
        after = []
        for _ in range(2):
            search = f"topic:{topic} language:JavaScript stars:>200 fork:false sort:stars-desc"
            output = subprocess.run(
                ["gh", "api", "graphql", "-f", f"query={QUERY}", "-f", f"search={search}", *after],
                check=True, stdout=subprocess.PIPE, encoding="utf-8",
            ).stdout
            page = json.loads(output)["data"]["search"]
            for repo in page["nodes"]:
                if repo["nameWithOwner"].lower() not in seen:
                    found[repo["nameWithOwner"]] = {
                        "repository": repo["nameWithOwner"],
                        "stars": repo["stargazerCount"],
                        "commit": repo["defaultBranchRef"]["target"]["oid"],
                    }
            after = ["-f", f"after={page['pageInfo']['endCursor']}"]
    candidates = sorted(found.values(), key=lambda repo: (-repo["stars"], repo["repository"]))
    (EVAL / "candidates.json").write_text(json.dumps(candidates, indent=2) + "\n", encoding="utf-8")
    print(f"{len(candidates)} candidates")


if __name__ == "__main__":
    main()
