# Tracker intelligence

`kae-spectra-intel` (`crates/intel/`) tells Spectra which trackers and SDKs an app uses: which
tracker a hostname belongs to, which tracker SDKs an Android APK's class names contain, and how
many distinct trackers of each kind that adds up to, so a rule can say "this app talks to 4 ad
networks". It does no I/O, so it builds for Android and iOS as well as the desktop.

## The dataset

The data is a dated copy of the [Exodus Privacy](https://exodus-privacy.eu.org) tracker list,
embedded in the binary:

| File | Holds |
| --- | --- |
| `crates/intel/data/exodus-trackers.json` | The trackers, normalized: `id`, `name`, `categories`, `website`, `code_signature`, `network_signature`, `creation_date`; sorted by id, categories sorted, one tracker per line |
| `crates/intel/data/PROVENANCE.json` | `dataset_version` (the fetch date, `2026.12.06`), source, URL, `retrieved_at` (UTC RFC 3339), licence ids, attribution, tracker count and the SHA-256 of the dataset file |
| `crates/intel/data/LICENSE-ODbL` | The licence notice (a notice with the official URLs, not the full licence text) |

Exodus categories are `Advertisement`, `Analytics`, `Crash reporting`, `Identification`,
`Location` and `Profiling`; a tracker can have several.

## Licence and attribution

Spectra's code, including this crate's, is MIT. The dataset file is not: the Exodus Privacy
database is made available under the
[Open Database License (ODbL) 1.0](https://opendatacommons.org/licenses/odbl/1-0/), and its
individual contents under the
[Database Contents License (DbCL) 1.0](https://opendatacommons.org/licenses/dbcl/1-0/).
`exodus-trackers.json` is a derived database and stays under ODbL 1.0. Anything that shows results
from it should carry the attribution in `PROVENANCE.json`:

> Tracker data from Exodus Privacy (https://exodus-privacy.eu.org), made available under the Open
> Database License (ODbL) 1.0; individual contents under the Database Contents License (DbCL) 1.0.

Exodus Privacy is the only source. Other tracker lists (DuckDuckGo Tracker Radar, Disconnect,
EasyPrivacy) are not used.

## Refreshing

```bash
scripts/intel-refresh.sh
```

fetches `https://reports.exodus-privacy.eu.org/api/trackers` (public, no authentication),
normalizes it with `jq` and rewrites `exodus-trackers.json` and `PROVENANCE.json`. The normalized
form is stable, so a refresh reviews as a per-tracker diff. `--date` fixes the retrieval time,
`--input` reads a saved response instead of fetching and `--out` writes elsewhere;
`scripts/test-intel-refresh.sh` uses them to test the script offline. The crate's tests check that
the provenance's count and SHA-256 match the embedded file and that every signature compiles.

## API

```rust
use spectra_intel::{Dataset, category};

let data = Dataset::embedded(); // parsed and compiled once
data.version();                 // "2026.12.06"
data.provenance();              // source, licences, attribution, checksum
data.trackers_for_domain("googleads.g.doubleclick.net");
data.trackers_for_classes(["com.google.firebase.analytics.FirebaseAnalytics"]);
let s = data.summarize(hosts, classes);
s.count(category::ADVERTISEMENT); // distinct ad networks
s.category_counts();              // category -> distinct trackers
data.skipped_signatures();        // source regexes that did not compile
```

Matching:

- **Hostnames** are lowercased and matched against each network signature alternative: it must
  start at the start of the hostname or just after a dot, and end at the end of the hostname.
  `example\.com` matches `example.com` and `cdn.example.com`, not `notexample.com`,
  `example.community` or `example.com.attacker.example`. An alternative that states its own
  boundary keeps it (`\.x\.com`, `.*\.x\.com`, `adservice\.google\..*`; a trailing `.`, `*`,
  `+` or `$` leaves the end open). A leading bare `.` (`.chartbeat\.com`) means "this domain or a
  subdomain", not a regex any-char. An empty network signature matches nothing.
- **Class names** (dotted, slashed or dex descriptors) are matched against code signatures as
  package prefixes from the start of the name, ending at a package boundary (end of name, `.`,
  `$`, `;`) unless the signature ends in `.`: `com.tune` matches `com.tune.Foo`, not
  `com.tunein.radio`. An alternative starting with `.` matches a package segment anywhere. Parsing
  dex files is out of scope.
- A signature alternative that is not a valid regular expression, or that matches every name (the
  empty string, or `.`, `.+`, `.*` alone), is skipped and counted in `skipped_signatures()`;
  loading never panics.

## Rules

`spectra_rules::rules::tracker_facts` turns a set of hostnames and classes into rule data (`count`,
`names`, `categories` with a count per category, `dataset_version`), and
`spectra_rules::rules::contacts_at_least` answers "at least N trackers in this category". The
projection exposes the facts per app as `item.trackers`, computed from the app's recorded
`network_endpoints`, so a YAML rule can match
`item.trackers.categories["Advertisement"] >= 4`. The shipped `app-many-trackers` rule uses the
same facts (at least 4 distinct Advertisement trackers) and names the dataset version in its
finding. Class names stay empty: there is no APK reader yet.
