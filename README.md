# VibeGuard

Explainable risk assessment for AI-generated Java microservices.

MSc Cyber Security and Digital Forensics thesis project, KNUST.
See `CLAUDE.md` for architecture, coding standards, and build order,
and `IMPLEMENTATION_LOG.md` for how implementation has diverged from
the original plan.

## Setup

```bash
python3.10 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

**If `import scipy` (or anything importing `scikit-learn`/`shap`) fails with a
`dlopen` error mentioning `_propack`/`__DATA/__thread_bss`:** this is a known
incompatibility between PyPI's prebuilt `scipy` wheel and very new macOS
builds — confirmed reproducible on a fresh venv, not specific to one checkout.
Fix by building `scipy` from source against Homebrew's toolchain:

```bash
brew install gcc openblas
PKG_CONFIG_PATH="/opt/homebrew/opt/openblas/lib/pkgconfig" \
  pip install --no-binary scipy --force-reinstall "scipy==1.15.3"
pip install --no-deps --force-reinstall "numpy==1.26.3"  # restore the pinned version
```

## Run with Docker (easiest - no local Python/venv setup needed)

Requires only Docker. Scan any Java project by path, from anywhere on disk:

```bash
scripts/scan.sh /path/to/your/java/project
```

This builds the image on first use (cached after that) and runs the scan
inside a container with the exact pinned dependencies from `requirements.txt`.
The project being scanned is mounted **read-only** - the scanner never writes
to, executes, or evaluates any code in the project it's scanning, the same
guarantee the native (non-Docker) path makes. Works for a directory or a
single supported file (a `.java` file or a conventional config file):

```bash
scripts/scan.sh ~/code/some-java-service
scripts/scan.sh ~/code/some-java-service --timeout 10   # extra args pass through
scripts/scan.sh ./src/main/java/com/example/UserRepository.java
```

To build and run the image manually instead of via the wrapper script:

```bash
docker build -t vibeguard .
docker run --rm --init -v /absolute/path/to/project:/scan-target:ro vibeguard /scan-target
```

## Run from a local Python install

From the repository root, scan a Java project through all five layers:

```bash
.venv/bin/python main.py data/sample_apps/ai-account-recovery-service
```

Replace the sample path with your Java project directory or a single supported
file. The report includes parsing outcomes, scored CWE findings with file/line
references, the Random Forest prediction, SHAP feature contributions, a
plain-language summary, and fixed advice on how to fix each CWE category found
(ordered by the highest Layer 3 score, so the most severe category is first).
If any input cannot be analysed, the report retains available findings and states
that assessment is incomplete; no project-level prediction is issued. Model
confidence is not the probability that the application is secure.

Exit code `0` means all discovered files parsed successfully with no rejected
paths or findings. Exit code `1` indicates findings or a scan failure; inspect
the report for the reason.

To capture the scan report and the full labelled-dataset evaluation together:

```bash
.venv/bin/python -m evaluation.thesis_orchestrator \
  data/sample_apps/ai-account-recovery-service \
  --output-dir dist/thesis_artifacts
```

The command prints a run directory containing scan text/JSON, evaluation
JSON/CSV, manifests, and a combined `thesis_summary.json`. Artifact capture
can succeed even when the scan reports findings or a captured error; inspect
`scan/scan_report.json` for `exit_code` and `error_message`.

To evaluate the model alone (leave-one-out metrics, the fixed baseline and the
exact McNemar test between them), compare against the blind human-rater
survey, time full scans, or run the project checks:

```bash
.venv/bin/python -m evaluation.evaluate
.venv/bin/python -m evaluation.human_baseline
.venv/bin/python -m evaluation.scan_timing --labelled-dataset
.venv/bin/pytest -q
.venv/bin/mypy .
.venv/bin/ruff check .
.venv/bin/black --check .
git diff --check
```

Scanning and model evaluation run locally. Target Java source is parsed, never
executed. Findings are heuristic candidates; the implementation log documents
coverage limits and the distinction between controlled-dataset results and
real-world generalization.

The v2.2 precision pass resolves HTTP-client ancestors using package names and
explicit imports, preserving same-named server contracts and nested endpoints.
CWE-20 excludes known library/container bodies from its missing-Bean-Validation
check only with the required type evidence; unknown or locally shadowed types
remain candidates. Potentially inherited member types and contracts shared with
concrete implementations are treated conservatively. This rule does not establish
that JSON schemas, collection
elements or business rules are validated. The classifier and labelled dataset
remain unchanged. Versioned evidence is recorded in `IMPLEMENTATION_LOG.md`.

## Supplementary evaluation and dependency auditing

The primary evaluation retains seed 42. The supplementary seed sweep reports
all seeds (0–19 and 42) without selecting a replacement or altering the contract:

```bash
.venv/bin/python -m evaluation.sensitivity --output /tmp/vibeguard-sensitivity.json
```

Human comparison output includes the always-medium comparator and per-rater
quadratic weighted Cohen kappa. It remains exploratory: the model was trained on
these projects, raters evaluated descriptions, and split medians allow either
adjacent level to count as an exact match. These statistics are not accuracy on
unseen projects or a significance test.

CI runs tests once with coverage, then audits requirements in a separate environment:

```bash
python3.10 -m venv /tmp/vibeguard-audit
/tmp/vibeguard-audit/bin/pip install pip-audit==2.10.1
/tmp/vibeguard-audit/bin/pip-audit -r requirements.txt
```

Safety is no longer a scanner dependency. Existing development environments may
still contain its old transitive packages; a requirements audit resolves the declared
installation and does not certify unrelated packages in an existing environment.
