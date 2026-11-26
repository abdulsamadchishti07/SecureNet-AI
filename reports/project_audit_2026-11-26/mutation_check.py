"""Run a small targeted mutation experiment in disposable source-only copies.

The application checkout is never modified. This is a diagnostic sample, not a
whole-project mutation coverage measurement. Each change must match exactly once.
"""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
OUT = Path(__file__).resolve().parent
MUTANTS = [
    ("selection_uses_test_holdout", "ml_engine/train.py",
     'validation = payload["splits"]["validation"]', 'validation = payload["splits"]["test"]',
     ["tests/test_training.py", "tests/test_evaluation.py"]),
    ("fabricated_accuracy_and_fpr", "ml_engine/train.py",
     '"accuracy": float(accuracy_score(y_true, y_pred)),', '"accuracy": 0.123456,',
     ["tests/test_evaluation.py"]),
    ("refresh_rotation_allows_reuse", "backend/main.py",
     '        revoke_jti(claims["jti"])\n        return issue_tokens(user.id, config)',
     '        # MUTANT: do not consume the old token\n        return issue_tokens(user.id, config)',
     ["tests/test_backend.py::test_access_and_sliding_refresh_token_rotation_and_expiry"]),
    ("low_confidence_gate_removed", "sniffer/rules.py",
     'if event.label != "BENIGN" and event.confidence >= self.confidence:',
     'if event.label != "BENIGN":',
     ["tests/test_response.py::test_policy_never_promotes_benign_web_or_low_score"]),
    ("forward_hook_changed_to_input", "backend/fw_helper.py",
     'hooks = ("input", "forward") if self.hook == "both" else (self.hook,)',
     'hooks = ("input",)',
     ["tests/test_enforcement.py::test_helper_forward_hook_builds_forward_chain_and_validates_hook"]),
]


def main():
    results = []
    for name, relative, before, after, selected in MUTANTS:
        with tempfile.TemporaryDirectory(prefix="securenet-audit-mutation-") as directory:
            copy = Path(directory)
            for folder in ("backend", "sniffer", "ml_engine", "scripts", "tests"):
                shutil.copytree(ROOT / folder, copy / folder,
                                ignore=shutil.ignore_patterns("__pycache__", "models", ".env", ".env.*"))
            (copy / "ml_engine/models").mkdir()
            shutil.copy(ROOT / "ml_engine/models/manifest.json", copy / "ml_engine/models/manifest.json")
            shutil.copy(ROOT / "pytest.ini", copy / "pytest.ini")
            target = copy / relative
            source = target.read_text()
            assert source.count(before) == 1, (name, "mutation anchor changed")
            target.write_text(source.replace(before, after, 1))
            started = time.monotonic()
            run = subprocess.run([sys.executable, "-m", "pytest", *selected, "-q", "--tb=short"],
                                 cwd=copy, capture_output=True, text=True, timeout=180)
            (OUT / ("mutation_" + name + ".log")).write_text(run.stdout + run.stderr)
            result = dict(name=name, file=relative, before=before, after=after, tests=selected,
                          returncode=run.returncode,
                          outcome="SURVIVED" if run.returncode == 0 else "KILLED" if run.returncode == 1 else "ERROR",
                          elapsed_seconds=round(time.monotonic() - started, 3),
                          summary=(run.stdout + run.stderr).strip().splitlines()[-1])
            results.append(result)
            print(json.dumps(result), flush=True)
            (OUT / "mutations.json").write_text(json.dumps({"scope": "five targeted mutations; not a coverage score",
                                                           "results": results}, indent=2) + "\n")


if __name__ == "__main__":
    main()
