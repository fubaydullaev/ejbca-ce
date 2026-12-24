import sys,zipfile
from pathlib import Path
w=Path(sys.argv[1]); dest=w/"ca-patches"
def patch(src,dst,replacements):
    with zipfile.ZipFile(src) as old,zipfile.ZipFile(dst,"w",zipfile.ZIP_DEFLATED) as new:
        for entry in old.infolist():
            if entry.filename not in replacements:
                new.writestr(entry,old.read(entry))
        for name,data in sorted(replacements.items()):
            new.writestr(name,data)
    print(dst.name,len(replacements),"patched classes")
def select(root, predicate):
    return {p.relative_to(root).as_posix():p.read_bytes() for p in root.rglob("*.class") if predicate(p)}
server=dest/"server"
patch(w/"app-patches/cesecore-common.jar",dest/"cesecore-common.jar",select(server,lambda p:p.name.startswith(("CABaseCommon","OzmstSignaturePolicy"))))
patch(w/"app-patches/cesecore-x509ca.jar",dest/"cesecore-x509ca.jar",select(server,lambda p:p.name.startswith("X509CAImpl")))
patch(w/"app-stock/ejbca-cli-compile/ejbca-ejb-cli.jar",dest/"ejbca-ejb-cli.jar",select(dest/"cli",lambda p:True))