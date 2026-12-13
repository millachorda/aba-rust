import struct,sys,os
d=open(sys.argv[1],'rb').read(); out=sys.argv[2]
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
        if va<=v<va+sz: return ro+(v-va)
name=b'frontend/app.js'; o=d.find(name); v=o2v(o)
key=struct.pack('<QQ',v,len(name)); t=d.find(key); assert t>0,'no entry'
# walk back to table start
while True:
    p=t-48; np_,nl=struct.unpack_from('<QQ',d,p); no=v2o(np_) if np_ else None
    if no is None or nl>300 or not d[no:no+nl].startswith(b'frontend'): break
    t=p
n=0
while True:
    np_,nl,dp,dl=struct.unpack_from('<QQQQ',d,t); no=v2o(np_)
    if no is None or nl>300: break
    nm=d[no:no+nl].decode()
    if not nm.startswith('frontend'): break
    path=os.path.join(out,nm.rstrip('/'))
    if nm.endswith('/'): os.makedirs(path,exist_ok=True)
    else:
        os.makedirs(os.path.dirname(path),exist_ok=True); open(path,'wb').write(d[v2o(dp):v2o(dp)+dl] if dl else b'')
    n+=1; t+=48
print('files',n)
