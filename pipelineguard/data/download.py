"""Download the public Hugging Face datasets into data/external/.

    python -m pipelineguard.data.download
"""
from __future__ import annotations

from huggingface_hub import hf_hub_download, list_repo_files

from . import EXTERNAL_DIR

DATASETS = {
    "microsoft/llmail-inject-challenge": [
        "README.md", "data/labelled_unique_submissions_phase1.json", "data/labelled_unique_submissions_phase2.json",
        "data/emails_for_fp_tests.json", "data/scenarios.json", "data/objectives_descriptions.json",
    ],
    "deepset/prompt-injections": None,  # None = every parquet file + README
    "Lakera/gandalf_ignore_instructions": None,
}
LOCAL_NAMES = {"microsoft/llmail-inject-challenge": "llmail-inject"}


def main() -> None:
    for repo, files in DATASETS.items():
        target = EXTERNAL_DIR / LOCAL_NAMES.get(repo, repo.replace("/", "__"))
        if files is None:
            files = [f for f in list_repo_files(repo, repo_type="dataset") if f.endswith(".parquet") or f == "README.md"]
        for f in files:
            hf_hub_download(repo, f, repo_type="dataset", local_dir=target)
            print(f"{repo}: {f}")


if __name__ == "__main__":
    main()
