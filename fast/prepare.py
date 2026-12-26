"""Build a second, isolated service copy from the exact measured Go candidate."""
from pathlib import Path
from hashlib import sha256
import argparse, json, shutil

HERE = Path(__file__).resolve().parent
PARENT = "e1898428455fbd866378bd5af5731a70dc5b956ed15fb9c13ff8cbd1fb4656a6"


def replace(data, needle, value):
    if data.count(needle)!=1:
        raise ValueError("unexpected upstream code")
    return data.replace(needle,value)


def create(source,dest):
    orig=(source/"evidence/inputs.json").read_bytes()
    if sha256(orig).hexdigest()!=PARENT or dest.exists() or dest.is_relative_to(source):
        raise ValueError("pinned parent and new output required")
    manifest=json.loads(orig)
    for name,value in manifest.items():
        if sha256((source/name).read_bytes()).hexdigest()!=value:
            raise ValueError("source mismatch")
    shutil.copytree(source,dest)
    header = "engine/include/verifork/cow_hamt.hpp"
    impl = "engine/src/core/cow_hamt.cpp"
    h=replace((source/header).read_bytes(),b"#include <cstddef>",b"#include <atomic>\n#include <cstddef>")
    h=replace(h,b"    struct Node {",b"""    struct Node {
        // Nodes are immutable after publication. A new node always starts cold.
        // No auxiliary object or reference is published through this atomic.
        mutable std::atomic<uint64_t> canonical_cache{0};""")
    cpp=replace((source/impl).read_bytes(),b"uint64_t CowHamt::state_hash() const {",
                b"""uint64_t CowHamt::state_hash() const {
    // Equal roots share every key, byte, taint, version and epoch. Store only
    // the canonical result. Zero is a legal answer and causes recomputation.
    if (root_) {
        const auto saved = root_->canonical_cache.load(std::memory_order_relaxed);
        if (saved != 0) return saved;
    }""")
    cpp=replace(cpp,b"    return h;\n}\n\nvoid CowHamt::collect_diff_all(",
                b"""    if (root_) root_->canonical_cache.store(h, std::memory_order_relaxed);
    return h;
}

void CowHamt::collect_diff_all(""")
    for path,raw in [(header,h),(impl,cpp)]:
        (dest/path).write_bytes(raw)
        manifest[path]=sha256(raw).hexdigest()
    (dest/'evidence/inputs.json').write_bytes((json.dumps(manifest,indent=2,sort_keys=True)+"\n").encode())


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source",type=Path,default=HERE.parent/"candidate/project")
    parser.add_argument("--out",type=Path,required=True)
    args=parser.parse_args()
    create(args.source.resolve(strict=True),args.out.resolve())
