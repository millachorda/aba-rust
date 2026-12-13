import struct,sys,re,collections
d=open(sys.argv[1],'rb').read()
pe=struct.unpack_from('<I',d,0x3c)[0]; nsec=struct.unpack_from('<H',d,pe+6)[0]; opt=struct.unpack_from('<H',d,pe+20)[0]
base=struct.unpack_from('<Q',d,pe+24+24)[0]; so=pe+24+opt; secs=[]
for i in range(nsec):
    vs,va,rs,ro=struct.unpack_from('<IIII',d,so+i*40+8); secs.append((va,max(vs,rs),ro))
def o2v(o):
    for va,sz,ro in secs:
        if ro<=o<ro+sz: return base+va+(o-ro)
def v2o(v):
    v-=base
    for va,sz,ro in secs:
        if 0<=v-va<sz: return ro+(v-va)
def varint(o):
    x=s=0
    while True:
        b=d[o]; o+=1; x|=(b&0x7f)<<s; s+=7
        if b<0x80: return x,o
def readname(o):
    flag=d[o]; n,p=varint(o+1); nm=d[p:p+n].decode('utf8','replace'); p+=n; tag=''
    if flag&2:
        tl,p2=varint(p); tag=d[p2:p2+tl].decode('utf8','replace')
    return nm,tag
# find fields arrays: scan 8-aligned for (nameptr,typptr,offset) sequences
rd=[s for s in secs]
cands={}
names_cache={}
def nameat(v):
    if v in names_cache: return names_cache[v]
    o=v2o(v); r=None
    if o is not None and o+3<len(d):
        try:
            nm,tag=readname(o)
            if re.fullmatch(r'[A-Za-z_]\w*',nm): r=(nm,tag)
        except Exception: pass
    names_cache[v]=r; return r
# structType: after 48-byte abi.Type: pkgpath(8) fields ptr(8) len(8) cap(8); Kind byte at +23 &0x1f ==25
out=[]
for o in range(0,len(d)-80,8):
    if d[o+23]&0x1f!=25: continue
    fp,fl,fc=struct.unpack_from('<QQQ',d,o+56)
    if not(0<fl<200 and fl==fc): continue
    fo=v2o(fp)
    if fo is None: continue
    fields=[]
    ok=True
    for i in range(fl):
        np_,tp,off=struct.unpack_from('<QQQ',d,fo+i*24)
        n=nameat(np_)
        if not n: ok=False;break
        to=v2o(tp); tname=None
        fields.append((n[0],n[1],tp))
    if not ok: continue
    strOff=struct.unpack_from('<i',d,o+40)[0]
    out.append((o,strOff,fields))
# find types base using struct with lang+zoom
tb=None
for o,s,f in out:
    if {'EveryHours','KeepDays','CapPercent'}== {x[0] for x in f}:
        for cand in [b'main.Prefs']:
            for m in re.finditer(re.escape(cand),d):
                nv=o2v(m.start()-2)
                if d[m.start()-1]==len(cand)+1 and d[m.start()-2:m.start()-1]: pass
        # name stored with '*' prefix: "*main.Prefs"
        m=d.find(b'*undo.Choices'); nv=o2v(m-2); tb=nv-s; break
print('typesbase',hex(tb) if tb else None, file=sys.stderr)
def tname_of_rtype(v):
    o=v2o(v)
    if o is None: return '?'
    s=struct.unpack_from('<i',d,o+40)[0]; tflag=d[o+20]
    no=v2o(tb+s)
    if no is None: return '?'
    nm,_=readname(no)
    return nm[1:] if tflag&2 else nm
for o,s,f in out:
    nm=tname_of_rtype(o2v(o))
    if not re.match(r'[a-z]\w*\.',nm): continue
    print(nm)
    for fn,tag,tp in f: print('   ',fn,tname_of_rtype(tp),tag)
