import collections
import hashlib
import json
import struct
from pathlib import Path

OUT = Path(__file__).parent
ROOT = OUT.parent
source = Path(r'C:\Alpha_Enhanced\Alpha_Enhanced.dll')
data = source.read_bytes()
identity = hashlib.sha256(data).hexdigest()
assert identity == '8e3563c7473aa332bad14353ef5ea0b45cd3690913db3b2223b787ba557844ef'
structure = json.loads((ROOT/'dll-structure/structure.json').read_text(encoding='utf-8'))
sections = structure['sections']
base = int(structure['image_base'],16)

def locate_rva(rva):
    for section in sections:
        start = int(section['rva'],16)
        delta = rva-start
        if 0 <= delta < max(section['virtual_size'],section['raw_size']):
            raw = int(section['file_offset'],16)+delta if section['file_offset'] and delta<section['raw_size'] else None
            return {'rva':hex(rva),'va':hex(base+rva),'file_offset':raw,'section':section['name']}
    return {'rva':hex(rva),'va':hex(base+rva),'file_offset':None,'section':None}

def locate_raw(raw):
    for section in sections:
        if section['file_offset'] and int(section['file_offset'],16)<=raw<int(section['file_offset'],16)+section['raw_size']:
            return locate_rva(int(section['rva'],16)+raw-int(section['file_offset'],16))
    return {'file_offset':raw,'rva':None,'va':None,'section':None}

def decoded(rva):
    location = locate_rva(rva)
    raw = location['file_offset']
    if raw is None:
        return None,location
    result = []
    for index in range(256):
        shift = index&31
        rotated = ((0x9a16bf2f<<shift)|(0x9a16bf2f>>((32-shift)&31)))&0xffffffff
        value = data[raw+index]^((rotated+index)&255)
        if value == 0:
            return bytes(result).decode('ascii'),location
        if not 32<=value<127:
            return None,location
        result.append(value)
    return None,location

first,second,length = 2314719,21150744,5268
assert data[first:first+length] == data[second:second+length]
back=0
while back<4096 and data[first-back-1]==data[second-back-1]:
    back+=1
forward=length
while forward<32768 and data[first+forward]==data[second+forward]:
    forward+=1
modules=[]
cursor=second
stop=None
while cursor<second+length:
    name_rva=struct.unpack_from('<I',data,cursor)[0]
    if name_rva == 0:
        stop={'reason':'zero module header','location':locate_raw(cursor)}
        cursor+=4
        break
    name,name_location=decoded(name_rva)
    if not name or not name.lower().endswith(('.dll','.exe')):
        stop={'reason':'module name failed bounded decode/extension check','raw_value':hex(name_rva),'location':locate_raw(cursor),'decoded':name}
        break
    module={'evidence_id':f'CORE10B-MODULE-{len(modules):02d}','header':locate_raw(cursor),'name':name,'name_location':name_location,'records':[]}
    cursor+=4
    while cursor<second+length:
        value=struct.unpack_from('<I',data,cursor)[0]
        if value==0:
            module['terminator']=locate_raw(cursor)
            cursor+=4
            break
        field1,field2,field3=struct.unpack_from('<III',data,cursor)
        symbol,symbol_location=(None,None) if field1&0x80000000 else decoded(field1)
        module['records'].append({'location':locate_raw(cursor),'first_word':hex(field1),'ordinal_candidate':field1&0xffff if field1&0x80000000 else None,'symbol':symbol,'symbol_location':symbol_location,'related':locate_rva(field2),'third_word':hex(field3)})
        cursor+=12
    modules.append(module)

records=[r for m in modules for r in m['records']]
result={'evidence_id':'CORE10B-METADATA-REVIEW-001','source':str(source),'sha256':identity,'first_copy':locate_raw(first),'second_copy':locate_raw(second),'equal_requested_bytes':length,'equal_run_extra_before':back,'equal_run_length_after_start':forward,'parsed_bytes':cursor-second,'parse_stop':stop,'module_count':len(modules),'record_count':len(records),'named_count':sum(r['symbol'] is not None for r in records),'ordinal_count':sum(r['ordinal_candidate'] is not None for r in records),'unresolved_named_count':sum(r['symbol'] is None and r['ordinal_candidate'] is None for r in records),'related_sections':dict(collections.Counter(r['related']['section'] for r in records)),'third_word_zero_count':sum(r['third_word']=='0x0' for r in records),'modules':modules}
(OUT/'metadata-review.json').write_text(json.dumps(result,ensure_ascii=False,indent=2),encoding='utf-8')
print(json.dumps({k:v for k,v in result.items() if k!='modules'},ensure_ascii=False,indent=2))
print(json.dumps([{'name':m['name'],'header':m['header'],'records':len(m['records']),'named':sum(r['symbol'] is not None for r in m['records']),'ordinals':[r['ordinal_candidate'] for r in m['records'] if r['ordinal_candidate'] is not None],'terminator':m.get('terminator')} for m in modules],ensure_ascii=False,indent=2))
print(json.dumps([r for r in records if r['symbol']=='GetPrivateProfileStringA'],ensure_ascii=False,indent=2))
