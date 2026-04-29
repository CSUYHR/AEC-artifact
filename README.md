# AEC Artifact Release

This repository provides the public artifact for the AEC project. Its goal is to support methodological transparency and partial reproducibility of the paper, rather than one-click replay of the full internal evaluation pipeline.

## Scope

This release is intended to let readers:

- inspect the benchmark structure under `data/`
- examine the extraction, translation, verification, and analysis scripts
- understand the expected input/output formats of the pipeline
- reconstruct key parts of the workflow in their own environment

This release is not intended to expose every internal experimental asset required to reproduce the exact paper tables without additional setup effort.

## Included

- benchmark datasets under `data/`
- extraction scripts:
  - `aec_generator.py`
  - `ast_generator.py`
  - `text_generator.py`
  - `aec_generator_test.py`
- translation scripts:
  - `api_batch_infer.py`
  - `api_batch_infer_aec.py`
  - `api_batch_infer_ast.py`
  - `api_batch_infer_text.py`
  - `api_batch_infer_aec_ablation.py`
  - `api_batch_infer_regenerate.py`
- verification scripts:
  - `verify.py`
  - `batch_verify.py`
  - `verify_auto_ini.py`
- analysis scripts:
  - `compute_mkr_mkp.py`
  - `exploit_level_paired_analysis.py`
  - `exploit_level_best_run_pair_analysis.py`
  - `category_breakdown_analysis.py`
- release documentation:
  - `DATA_AVAILABILITY_STATEMENT.md`
  - `ARTIFACT_RELEASE_PLAN.md`
  - `config.ini.example`

## Not Included

This release intentionally excludes:

- API keys, tokens, and `.env` files
- private SSH keys
- machine-specific `config.ini`
- logs and local cache files
- intermediate generation outputs
- internal verification infrastructure details not necessary for understanding the benchmark-facing workflow

## Configuration

Copy `config.ini.example` to `config.ini` and adapt it to your local verification environment.

Set model credentials through environment variables, for example:

```bash
export DEEPSEEK_API_KEY=...
export YUNWU_API_KEY=...
export OPENAI_API_KEY=...
```

`verify.py` also supports environment overrides such as:

```bash
export AEC_VERIFY_CONFIG=config.ini
export AEC_VERIFY_SERVICE_HOST=127.0.0.1
export AEC_VERIFY_SERVICE_USER=root
export AEC_VERIFY_SERVICE_PASSWORD=
```

## Workflow Overview

The released scripts reflect the workflow used in the paper:

1. extract auxiliary representations from source exploits
2. translate source exploits with different enhancement settings
3. validate generated modules in a local verification environment
4. aggregate exploit-level outcomes and compute analysis statistics

The expected outputs of the main stages are visible from the scripts themselves:

- extraction scripts produce representation JSON files
- translation scripts produce JSONL outputs
- verification scripts produce level-based result summaries
- analysis scripts consume those summaries and export CSV outputs

## Reproducibility Boundary

This repository supports:

- inspection of the method
- reconstruction of the benchmark-facing workflow
- partial reruns in a user-provided environment

This repository does not provide:

- a turnkey environment for exact replay of all reported numbers
- pre-generated intermediate artifacts for every experiment
- the full internal verification deployment used during development

In particular, the extracted AEC/AST/Text JSON files and the full inference result directories are omitted from this clean release. Re-running those steps may produce small differences due to external model updates, API-side changes, and environment differences.

## Verification Note

The verification components are released in sanitized form. The public artifact preserves the benchmark-facing verification interface, but does not include the full environment-specific backend used in the internal evaluation pipeline.

In particular:

- `mode=0` is retained only as a lightweight public loadability-oriented interface
- the full `mode=1` success-verification backend used in the original experiments is intentionally not released in this repository

Users who wish to run end-to-end validation must rebuild their own local backend and benchmark targets using public dependencies where applicable.

## Practical Use

This release is best treated as:

- a transparency artifact for understanding the method and workflow
- a starting point for rebuilding selected experiments
- a benchmark-and-script package rather than a one-command reproduction bundle
