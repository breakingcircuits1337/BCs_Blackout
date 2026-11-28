# Personal Privacy Defense (experimental)

The original CLI remains unchanged. This companion uses only the Python standard library and reads the existing registry and request state without modifying them. It requires the full repository (including brokers.json).

## A. Dashboard

Run:

    python privacy_defense.py dashboard

Open the private loopback URL printed in the terminal. Stop with Ctrl+C. The dashboard is read-only, uses bundled local graph assets and no external assets, does not display the identity profile or request bodies, and does not send or approve mail. It shows broker classifications, exposure states, request deadlines and relationship evidence. Do not expose the server through a tunnel or reverse proxy. Anyone with local access and the private URL can view it.

## B. Broker intelligence

    python privacy_defense.py intelligence --search people
    python privacy_defense.py intelligence --priority critical

Name-based classifications are low-confidence leads, not verified assessments. Unknown is not low risk. Registry entries are not evidence that a broker holds your data. Platforms are separate. Review classifications before taking action.

## C. Relationship graph

    python privacy_defense.py graph

JSON nodes and typed edges connect broker IDs to exact website, privacy-page and email hosts. Shared hosts are associations, not evidence of shared ownership or data exchange. The dashboard includes an interactive, offline SVG explorer as well as the original static tables. Search broker names, IDs or domains; select a result to explore one or two hops; filter edge types and confidence; click a node or its keyboard-accessible neighbor button to recenter. Back and Reset restore navigation. Zoom and scroll pan the canvas. Each view is capped at 60 nodes; refine filters when truncated. Parallel edges are visually grouped, with individual directions, sources and confidence preserved in the evidence table. Reviewed links are supplied metadata, not independently verified findings. JSON can still be imported into other local visualization tools.

Optionally supply a local, reviewed public metadata JSON file:

    python privacy_defense.py --review-file reviewed.json graph

Shape (IDs are illustrative; use real IDs from intelligence output):

    {
      "classifications": {
        "example-id": {
          "category": "people-search",
          "priority": "critical",
          "source_url": "https://example.org/public-disclosure"
        }
      },
      "relationships": [
        {
          "from": "example-id",
          "to": "other-id",
          "kind": "parent_of",
          "confidence": "high",
          "source_url": "https://example.org/public-disclosure"
        }
      ]
    }

Supported relationship types: parent_of, affiliate_of, data_provider_to. Confidence is low, medium or high. The tool validates structure and HTTPS URL syntax, not the truth of the source. Review sources manually. Never put private data in the public metadata file.

## D. Exposure discovery

First identify a broker ID using intelligence. Search for your own listing manually, using an authorized service or public listing. The tool does not submit your identity to a search engine or broker, scrape listings, bypass access controls or fetch evidence URLs.

    python privacy_defense.py record example-id suspected --type search_result
    python privacy_defense.py record example-id confirmed --type public_listing --confirm
    python privacy_defense.py record example-id removal_requested --type public_listing --confirm
    python privacy_defense.py record example-id reported_removed --type broker_response --confirm
    python privacy_defense.py record example-id verified_removed --type manual_recheck --confirm
    python privacy_defense.py exposures

The evidence URL is prompted for without normal terminal echo; only its host is saved. Use a private terminal. Confirm only evidence about your own data. Verified removal means a previously confirmed listing is no longer visible on manual review, not that every copy was deleted. Reappearance can be recorded after reported or verified removal. Dismiss false positives. Legacy request records are kept separate from exposure claims.

The separate privacy_exposure.sqlite3 database lives under FDB_HOME or the existing application home. It records broker IDs, status transitions, evidence type, host and timestamp, not full evidence URLs or personal identifiers. It is not encrypted; use OS disk encryption and a private account. Broker IDs and hosts can still be sensitive. Removing the database deletes this companion's exposure history. The original app's files are not changed.

## Tests

    python -m unittest test_privacy_defense -v
    python -m unittest -v

The first release intentionally avoids auto-discovery network requests, automatic emails, an AI dependency, fabricated ownership information, or a misleading privacy score. Existing CLI sending security is not changed by this companion.

Graph logic tests (optional for local development; no runtime Node.js dependency):

    node --test test_privacy_graph.js
