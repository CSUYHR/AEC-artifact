## Artifact Release Plan

### Recommended Public Contents

Release these files or directories:

- `aec_generator.py`
- `ast_generator.py`
- `text_generator.py`
- `api_batch_infer.py`
- `api_batch_infer_aec.py`
- `api_batch_infer_ast.py`
- `api_batch_infer_text.py`
- `api_batch_infer_aec_ablation.py`
- `api_batch_infer_regenerate.py`
- `batch_verify.py`
- `compute_mkr_mkp.py`
- `data/dataset_135/` for samples you are allowed to redistribute
- `data/dataset_135/aec_results_deepseek_135.json`
- `data/dataset_135/ast_results_deepseek_135.json`
- `data/dataset_135/text_results_deepseek_135.json`
- processed result summaries under `result/` and `MKR_result/` that support tables in the paper
- a top-level `README.md` describing setup, running order, and expected outputs
- an environment file or dependency list

### Do Not Release

Do not publish these:

- `.env`
- API keys or tokens
- private SSH keys such as `id_rsa`
- machine-specific config values in `config.ini`
- full third-party images, proprietary environments, or anything you do not have permission to redistribute
- logs containing secrets, private paths, or internal service endpoints

### What To Do About `verify`

Yes, it is reasonable to release only the verification targets corresponding to the benchmark dataset, rather than your entire verify-side infrastructure.

That is the right boundary for the paper, because your claim is reproducibility of the reported experiments, not release of every internal machine or service you used during development.

The recommended wording is:

- release the dataset-associated target definitions, setup scripts, and documentation needed to reconstruct the benchmark environments
- do not release unrelated internal infrastructure, private deployment details, or full machine snapshots
- if some targets depend on third-party projects, provide scripts and pinned references instead of mirroring those projects directly

### Practical Recommendation For `verify/` Release

Prefer releasing:

- a cleaned `verify.py`
- `batch_verify.py`
- a sanitized example `config.ini.example`
- scripts that build only the benchmark targets used in `dataset_135`
- a mapping file from `poc_id` to target setup instructions if needed

Avoid releasing:

- your exact internal hostnames, IPs, SSH credentials, and absolute private paths
- unrelated targets not used in the paper
- raw infrastructure dumps

### Suggested README Sentence

We release the verification scripts and the setup assets required to reconstruct the benchmark targets used in `dataset_135`. We do not distribute unrelated internal infrastructure or third-party components verbatim; instead, we provide setup scripts and pinned references sufficient for reproducing the evaluation.
