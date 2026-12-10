"""Bounded offline symbol provenance. Output only basenames, never embedded developer paths."""
from pathlib import Path, PureWindowsPath
import hashlib
import json
import lzma
import struct
import uuid

out=Path(__file__).resolve().parent
root=out.parent
digest=lambda b:hashlib.sha256(b).hexdigest()
def findall(buf, needle):
    start=0
    while (pos:=buf.find(needle,start))!=-1:
        yield pos
        start=pos+1
def symbol_candidates(data):
    entries=[]
    for tag,header in [(b"RSDS",24),(b"NB10",16)]:
        for pos in findall(data,tag):
            end=data.find(b"\0",pos+header,pos+header+1024)
            if end<0:continue
            name=data[pos+header:end]
            if not name.lower().endswith(b".pdb") or len(name)<5 or any(x<32 for x in name):continue
            basename=PureWindowsPath(name.decode("utf-8",errors="replace")).name
            age=struct.unpack_from("<I",data,pos+header-4)[0]
            row=dict(tag=tag.decode(),decoded_or_raw_offset=hex(pos),basename=basename,age=age)
            if tag==b"RSDS":
                row["guid"]=str(uuid.UUID(bytes_le=data[pos+4:pos+20]))
            else:
                row["signature"]=hex(struct.unpack_from("<I",data,pos+8)[0])
            entries.append(row)
    return entries
def pe_fields(b):
    pe=struct.unpack_from("<I",b,60)[0]
    opt=pe+24
    assert b[pe:pe+4]==b"PE\0\0" and struct.unpack_from("<H",b,opt)[0]==0x20b
    base=struct.unpack_from("<Q",b,opt+24)[0]
    assert struct.unpack_from("<I",b,opt+108)[0]>=7
    p=opt+112+6*8
    rva,size=struct.unpack_from("<II",b,p)
    section_table=opt+struct.unpack_from("<H",b,pe+20)[0]
    sections=[]
    for i in range(struct.unpack_from("<H",b,pe+6)[0]):
        row=section_table+40*i
        name=b[row:row+8].rstrip(b"\0").decode("ascii")
        vs,start,raw_size,raw=struct.unpack_from("<IIII",b,row+8)
        sections.append((name,vs,start,raw_size,raw))
    rd,=[s for s in sections if s[0]==".rdata"]
    coff_symbols,coff_count=struct.unpack_from("<II",b,pe+12)
    return dict(debug_entry_raw_offset=hex(p),debug_entry_bytes=b[p:p+8].hex(),
        debug_rva=hex(rva),debug_size=size,image_base=hex(base),rdata_rva=hex(rd[2]),
        coff_field_raw_offset=hex(pe+12),coff_symbol_table_offset=coff_symbols,coff_symbol_count=coff_count)
pair=json.loads((root/"component-build-comparison-20261118/evidence.json").read_text(encoding="utf-8-sig"))
samples=[]
for name,path,expected in [
    ("installed",Path("C:/Alpha_Enhanced/Alpha_Enhanced.dll"),pair["current_disk_sha256"]),
    ("ghidra_import",root/"dll-20261107/evidence/imported-Alpha_Enhanced.dll",pair["project_filebytes_sha256"])]:
    raw=path.read_bytes()
    assert digest(raw)==expected
    if name=="installed":
        rd=(root/"core-static-20261111/unpacked-rdata.bin").read_bytes()
        manifest=json.loads((root/"core-static-20261111/mapped-stream-probe.json").read_text(encoding="utf-8-sig"))
        sm,=[i for i in manifest["results"] if i["section"]==".rdata"]
        sha=sm["output_sha256"]
        packed_offset=sm["source_file_offset"]
    else:
        sm,=[i for i in pair["streams"] if i["section"]==".rdata"]
        packed_offset=int(sm["compressed_offset"],16)
        dec=lzma.LZMADecompressor(format=lzma.FORMAT_RAW,filters=[dict(id=lzma.FILTER_LZMA1,dict_size=67108864,lc=3,lp=0,pb=2)])
        rd=dec.decompress(raw[packed_offset:packed_offset+sm["compressed_bytes"]],max_length=sm["output_bytes"]+1)
        assert dec.eof and not dec.unused_data and len(rd)==sm["output_bytes"]
        sha=sm["output_sha256"]
    assert digest(rd)==sha
    fields=pe_fields(raw)
    decoded=symbol_candidates(rd)
    for row in decoded:
        row["static_va"]=hex(int(fields["image_base"],16)+int(fields["rdata_rva"],16)+int(row["decoded_or_raw_offset"],16))
    samples.append(dict(sample=name,path=str(path),sha256=expected,pe=fields,
        original_file_candidates=symbol_candidates(raw),rdata_sha256=sha,compressed_stream_file_offset=hex(packed_offset),
        rdata_candidates=decoded,rdata_pdb_ascii_extension_hits=len(list(findall(rd.lower(),b".pdb")))))
# Do not traverse symlinks/junctions or archives; only look for user-supplied support files.
import os
scans=[]
for base in (Path("C:/Alpha_Enhanced"),root,Path.home()/"Downloads"):
    names=[]
    errs=[]
    for folder,dirs,files in os.walk(base,onerror=lambda e: errs.append(str(e.filename)),followlinks=False):
        dirs[:]=[n for n in dirs if not (Path(folder)/n).is_junction() and not (Path(folder)/n).is_symlink()]
        for f in files:
            if Path(f).suffix.lower() in {".pdb",".map"}:names.append(str(Path(folder)/f))
    scans.append(dict(root=str(base),candidates=names,enumeration_errors=errs))
toy_guid=uuid.UUID("00112233-4455-6677-8899-aabbccddeeff")
toy=b"XRSDS"+toy_guid.bytes_le+struct.pack("<I",7)+b"test.pdb\0"
assert symbol_candidates(toy)==[dict(tag="RSDS",decoded_or_raw_offset="0x1",basename="test.pdb",age=7,guid=str(toy_guid))]
res=dict(evidence_id="ALPHA18-SYMBOL-PROVENANCE",samples=samples,local_file_inventory=scans,positive_control="synthetic RSDS GUID, age and basename verified",
    limitations="PE debug directory fields and COFF header, full raw files and decoded .rdata scanned for bounded RSDS/NB10 records. Standalone PDB/MAP suffixes only. No archive inspection, network symbol service, mounted project modification, or target execution.")
(out/"evidence.json").write_text(json.dumps(res,ensure_ascii=False,indent=2),encoding="utf-8")
for s in samples:print(s["sample"],s["pe"],s["original_file_candidates"],s["rdata_candidates"],s["rdata_pdb_ascii_extension_hits"])
print([(p["root"],len(p["candidates"]),len(p["enumeration_errors"])) for p in scans])

