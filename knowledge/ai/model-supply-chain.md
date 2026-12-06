---
id: "ai-model-supply-chain"
domain: "ai"
title: "Model supply chain: provenance, unsafe serialization and poisoned artifacts"
source_url: "https://genai.owasp.org/llmrisk/llm032025-supply-chain/"
source_version: "OWASP Top 10 for LLM Applications 2025 (LLM03, LLM04) / MITRE ATLAS 5.6.0 / OpenSSF Model Signing"
retrieved_at: "2026-12-06"
content_type: "synthesis"
language: "en"
review_status: "editorial"
cwe_ids: ["CWE-502", "CWE-494", "CWE-829", "CWE-345"]
owasp_ids: ["A03:2025", "A08:2025"]
asvs_chapters: ["V15"]
attack_ids: ["T1195", "T1195.001"]
related_ids: ["supply-chain-provenance-sbom", "web-deserialization-prototype-pollution", "supply-chain-dependency-confusion-ci-triggers", "ai-rag-injection"]
---
# Model supply chain: provenance, unsafe serialization and poisoned artifacts

## Control objective

A model file is both code and data. Loading a pickle-based checkpoint can execute arbitrary code on the training host or inference server, and a model, adapter or dataset from an unverified publisher can carry a backdoor that no unit test triggers. Inventory every base model, fine-tune, LoRA adapter, tokenizer, embedding model and dataset: its source, exact revision, file format, license and who approved it.

## Architecture and review signals

- Loaders that deserialize pickle: `torch.load` with `weights_only=False`, `pickle.load`, `joblib.load`, `numpy.load(..., allow_pickle=True)`, and files ending in `.pt`, `.pth`, `.bin`, `.ckpt` or `.pkl`. PyTorch changed the `weights_only` default to `True` in version 2.6; older pins and explicit overrides remain exposed.
- `trust_remote_code=True` in Hugging Face `from_pretrained` calls, which runs Python shipped inside the model repository.
- Model references by mutable name or branch (`org/model`, `main`) with no `revision` commit hash and no checksum.
- Publisher names close to a known organization, recently created accounts, or repositories with few downloads serving a popular model name.
- Adapters and datasets merged from third parties with no review, and training pipelines that scrape or accept user-contributed data without filtering or lineage.
- No signature check before deployment and no inventory that links a served model to its training data and base model.

## Defensive pattern

Prefer weight formats that hold only tensors, such as safetensors, and refuse pickle-based formats from outside the organization. Where a pickle file is unavoidable, load it with `weights_only=True`, scan it first, and run the conversion in an isolated job with no credentials and no network. Mirror approved models into an internal registry, pin by commit hash and digest, and deny direct hub pulls from production. Sign model artifacts at the end of training and verify at deploy time, for example with the OpenSSF model signing tooling built on Sigstore. Publish an AI bill of materials (CycloneDX ML-BOM or the SPDX 3.0 AI and Dataset profiles).

For poisoning, keep dataset lineage, hold out a trusted evaluation set, and compare behaviour of a new model or adapter with the previous version on trigger-style probes before promotion. These controls map to OWASP LLM03:2025 Supply Chain and LLM04:2025 Data and Model Poisoning, and to MITRE ATLAS AML.T0010 AI Supply Chain Compromise, AML.T0058 Publish Poisoned Models, AML.T0019 Publish Poisoned Datasets, AML.T0020 Poison Training Data, AML.T0018 Manipulate AI Model and AML.T0011.000 Unsafe AI Artifacts.

## Verification

Search the codebase for `torch.load(`, `pickle.load(`, `joblib.load(`, `allow_pickle=True` and `trust_remote_code=True`. In a sandbox, place a benign test pickle that writes a marker file on load, and confirm the loading path refuses it and the scanner flags it. Change one byte of a stored model and confirm deployment fails signature or digest verification. Pick one served model and trace it to base model, dataset versions and approver using only the bill of materials.

## Primary references

- [OWASP LLM03:2025 Supply Chain](https://genai.owasp.org/llmrisk/llm032025-supply-chain/)
- [OWASP LLM04:2025 Data and Model Poisoning](https://genai.owasp.org/llmrisk/llm042025-data-and-model-poisoning/)
- [MITRE ATLAS](https://atlas.mitre.org/)
- [Python pickle module documentation](https://docs.python.org/3/library/pickle.html)
- [PyTorch torch.load documentation](https://docs.pytorch.org/docs/stable/generated/torch.load.html)
- [Hugging Face Hub, Pickle Scanning](https://huggingface.co/docs/hub/security-pickle)
- [Hugging Face safetensors](https://huggingface.co/docs/safetensors/index)
- [Sigstore model-transparency (model signing)](https://github.com/sigstore/model-transparency)
- [OpenSSF Model Signing](https://openssf.org/projects/model-signing/)
- [CycloneDX Machine Learning Bill of Materials](https://cyclonedx.org/capabilities/mlbom/)
- [SPDX Specification 3.0.1](https://spdx.github.io/spdx-spec/v3.0.1/)
- [NIST AI 100-2 E2025, Adversarial Machine Learning](https://csrc.nist.gov/pubs/ai/100/2/e2025/final)
