import sys,pathlib
sys.path.insert(0,str(pathlib.Path(__file__).parent))
import eol_radar as e
assert e._spec_of("!=3.2.1")[1]=="wildcard"
assert e._spec_of("git+https://x@1.2")[1]=="wildcard"
assert e._spec_of("18.x")==("18","pinned")
deps=e.parse_requirements("-r other.txt\ndjango @ https://x\nrequests==2.0\n")
assert len(deps)==3 and deps[0]["spec"]=="wildcard" and deps[1]["spec"]=="wildcard",deps
print("eol regressions ok")
