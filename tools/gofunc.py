# usage: gofunc.py BIN REGEX [--list]   -> annotated disassembly of matching Go funcs
import struct,sys,re,subprocess,bisect,os,pickle
B=sys.argv[1]; d=open(B,'rb').read()
pe=struct.unpack_from('<I',d,0x3c)[0]; nsec=struct.unpack_from('<H',d,pe+6)[0]; opt=struct.unpack_from('<H',d,pe+20)[0]
base=struct.unpack_from('<Q',d,pe+24+24)[0]; so=pe+24+opt; secs=[]
for i in range(nsec):
    vs,va,rs,ro=struct.unpack_from('<IIII',d,so+i*40+8); secs.append((va,max(vs,rs),ro,rs))
def v2o(v):
    v-=base
    for va,sz,ro,rs in secs:
        if 0<=v-va<rs: return ro+(v-va)
def o2v(o):
    for va,sz,ro,rs in secs:
        if ro<=o<ro+rs: return base+va+(o-ro)
cache=B+'.funcs.pkl'
if os.path.exists(cache): funcs=pickle.load(open(cache,'rb'))
else:
    p=d.find(b'\xf1\xff\xff\xff\x00\x00\x01\x08')
    nfunc,nfiles,textStart,fnoff,cuoff,fileoff,pcoff,ftaboff=struct.unpack_from('<QQQQQQQQ',d,p+8)
    # textStart is VA
    ftab=p+ftaboff; funcdata=p+ftaboff; names=p+fnoff
    tv=[base+va for va,sz,ro,rs in secs][0]
    if textStart<base: textStart+=tv
    funcs=[]
    for i in range(nfunc):
        eoff,foff=struct.unpack_from('<II',d,ftab+i*8)
        fo=funcdata+foff
        nameoff=struct.unpack_from('<i',d,fo+4)[0]
        e=d.find(b'\0',names+nameoff); nm=d[names+nameoff:e].decode('utf8','replace')
        funcs.append((textStart+eoff,nm))
    eoff_end=struct.unpack_from('<I',d,ftab+nfunc*8)[0]
    funcs.append((textStart+eoff_end,'<end>'))
    pickle.dump(funcs,open(cache,'wb'))
addrs=[f[0] for f in funcs]
def fname(a):
    i=bisect.bisect_right(addrs,a)-1
    if i<0: return None
    return funcs[i][1]+('' if funcs[i][0]==a else '+%x'%(a-funcs[i][0]))
rx=re.compile(sys.argv[2])
sel=[(i,f) for i,f in enumerate(funcs[:-1]) if rx.search(f[1])]
if '--list' in sys.argv:
    for i,(a,n) in sel: print(hex(a),funcs[i+1][0]-a,n)
    sys.exit()
OD=open(os.path.join(os.path.dirname(__file__),'od.txt')).read().strip().replace('/c/','C:/')
def strat(v,n):
    o=v2o(v)
    if o is None or n<=0 or n>400: return None
    s=d[o:o+n]
    try: t=s.decode('utf8')
    except: return None
    return t if t.isprintable() else None
def table(v):
    o=v2o(v)
    if o is None: return None
    got=[];miss=0
    for k in range(0,96*8,8):
        if o+k+16>len(d): break
        p,l=struct.unpack_from('<QQ',d,o+k)
        if 0<l<300:
            t=strat(p,l)
            if t is not None and (len(t)>1 or t.isalnum()):
                got.append(t); continue
    return got if len(got)>=2 else None
for i,(a,n) in sel:
    end=funcs[i+1][0]
    out=subprocess.run([OD,'-d','--no-show-raw-insn','-M','intel','--start-address=%#x'%a,'--stop-address=%#x'%end,B],capture_output=True,text=True).stdout
    print('=== ',n)
    lines=[l for l in out.splitlines() if re.match(r'\s*[0-9a-f]+:',l)]
    pend=None
    for l in lines:
        ins=l.split(':',1)[1].strip(); note=''
        m=re.search(r'# 0x([0-9a-f]+)',l)
        if 'call' in ins or ins.startswith('j'):
            m2=re.search(r'0x([0-9a-f]+)',ins)
            if m2 and 'call' in ins:
                fn=fname(int(m2.group(1),16)); note=' ; '+str(fn)
                if fn and (fn.startswith('runtime.') and not fn.startswith('runtime.concatstring') ) and 'gcWriteBarrier' in fn: continue
        if m and 'lea' in ins:
            pend=int(m.group(1),16)
            fn=fname(pend)
            if fn and not fn.startswith('<'): note=' ; &'+fn
            else:
                tab=table(pend)
                if tab: note=' ; TABLE'+repr(tab)
        mm=re.search(r'mov\s+(?:\w+|qword ptr \[[^\]]+\]), (0x[0-9a-f]+|\d+)$',ins)
        if pend and mm:
            s=strat(pend,int(mm.group(1),0))
            if s is not None: note=' ; "%s"'%s; pend=None
        if not note:
            for im in re.findall(r'0x([0-9a-f]{4,16})\b',ins):
                v=int(im,16); bs=v.to_bytes((len(im)+1)//2,'little').rstrip(b'\0')
                if len(bs)>=2 and all(32<=c<127 for c in bs) and not ins.startswith(('call','j')):
                    note=" ; imm'%s'"%bs.decode(); break
        if 'gcWriteBarrier' in note: continue
        print('  '+ins+note)
