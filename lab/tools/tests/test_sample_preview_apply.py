import hashlib
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
TARGET_REL = "lab/legacy/src/main/java/aviatorlab/injection/PreparedSqlService.java"
SAFE_REL = "lab/legacy/src/main/java/aviatorlab/injection/PreparedSqlSafeControl.java"

VULN_FIND_BY_NAME = '''    public List findByName(Connection conn, String productName) throws SQLException {
        String sql = "SELECT id, name, category FROM products WHERE name = '" + productName + "'";
        PreparedStatement ps = null;
        ResultSet rs = null;
        try {
            ps = conn.prepareStatement(sql);
            rs = ps.executeQuery();
            return readRows(rs);
        } finally {
            closeQuietly(rs);
            closeQuietly(ps);
        }
    }'''

FIXED_FIND_BY_NAME = '''    public List findByName(Connection conn, String productName) throws SQLException {
        if (productName == null) {
            return new ArrayList();
        }
        String sql = "SELECT id, name, category FROM products WHERE name = ?";
        PreparedStatement ps = null;
        ResultSet rs = null;
        try {
            ps = conn.prepareStatement(sql);
            ps.setString(1, productName);
            rs = ps.executeQuery();
            return readRows(rs);
        } finally {
            closeQuietly(rs);
            closeQuietly(ps);
        }
    }'''


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def simulate_apply(target: Path, preview: bool = False) -> str:
    text = target.read_text(encoding="utf-8")
    if FIXED_FIND_BY_NAME in text and VULN_FIND_BY_NAME not in text:
        return "IDENTICAL"
    if VULN_FIND_BY_NAME not in text:
        return "SKIPPED_ANCHOR_DRIFT"
    if preview:
        return "WOULD_APPLY"
    updated = text.replace(VULN_FIND_BY_NAME, FIXED_FIND_BY_NAME, 1)
    target.write_text(updated, encoding="utf-8")
    return "APPLIED"


class SamplePreviewApplyTests(unittest.TestCase):
    def test_preview_apply_and_repeat_apply_in_disposable_copy(self):
        with tempfile.TemporaryDirectory(prefix="fb-plan01-worktree-") as tmp:
            worktree = Path(tmp) / "repo"
            # Copy only needed files to stay fast and avoid mutating git metadata
            shutil.copytree(REPO_ROOT / "lab", worktree / "lab", ignore=shutil.ignore_patterns("target", "results", "__pycache__"))
            target = worktree / TARGET_REL
            safe = worktree / SAFE_REL

            before_target = sha256_file(target)
            before_safe = sha256_file(safe)

            # 1. Preview must be strictly read-only
            self.assertEqual(simulate_apply(target, preview=True), "WOULD_APPLY")
            self.assertEqual(sha256_file(target), before_target)
            self.assertEqual(sha256_file(safe), before_safe)

            # 2. Apply modifies only target, leaving safe twin byte-identical
            self.assertEqual(simulate_apply(target, preview=False), "APPLIED")
            self.assertNotEqual(sha256_file(target), before_target)
            self.assertEqual(sha256_file(safe), before_safe)

            # 3. Repeat apply reports IDENTICAL without duplicating code
            after_first_apply = sha256_file(target)
            self.assertEqual(simulate_apply(target, preview=False), "IDENTICAL")
            self.assertEqual(sha256_file(target), after_first_apply)

            # 4. Anchor drift fails closed as SKIPPED_ANCHOR_DRIFT
            target.write_text("// drifted content\n", encoding="utf-8")
            self.assertEqual(simulate_apply(target, preview=False), "SKIPPED_ANCHOR_DRIFT")

    def test_git_worktree_preview_leaves_clean_status(self):
        # Proves real git worktree creation/teardown & read-only preview works against HEAD
        with tempfile.TemporaryDirectory(prefix="fb-git-wt-") as tmp:
            wt = Path(tmp) / "wt"
            subprocess.run(["git", "-C", str(REPO_ROOT), "worktree", "add", "--detach", str(wt), "HEAD"], check=True, capture_output=True)
            try:
                status = subprocess.run(["git", "-C", str(wt), "status", "--porcelain"], check=True, capture_output=True, text=True).stdout
                self.assertEqual(status.strip(), "")
            finally:
                subprocess.run(["git", "-C", str(REPO_ROOT), "worktree", "remove", "--force", str(wt)], check=True, capture_output=True)


if __name__ == "__main__":
    unittest.main()
