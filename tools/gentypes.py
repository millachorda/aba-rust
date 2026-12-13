import re,sys
src=open(sys.argv[1]).read().split('\n')
structs={};cur=None
for l in src:
    if l and not l.startswith(' '): cur=l.strip(); structs[cur]=[]
    elif l.strip() and cur:
        p=l.strip().split(' ',2); 
        if len(p)==2: p.append('')
        structs[cur].append(p)
PFX={'appapi':'','main':'','whatsnew':'Wn','undo':'Undo','netshield':'Ns','activity':'Activity','config':''}
def rname(g):
    pk,n=g.split('.',1); p=PFX[pk]
    r=n if (p=='' or n.startswith(p)) else p+n
    return r[0].upper()+r[1:]
want=[k for k,v in structs.items() if k.split('.')[0] in PFX and v and all('json:' in f[2] for f in v if f[0][0].isupper() and f[2]!='json:"-"' ) and any('json:' in f[2] for f in v)]
want=[k for k in want if not k.startswith('config.') or k in ('config.UndoDisk','config.UndoCopy')]
want=[w for w in want if w!='appapi.Result']+['appapi.Result']
names={rname(k) for k in want}
def rtype(t):
    if t=='string':return 'String'
    if t=='bool':return 'bool'
    if t in('int','int64'):return 'i64'
    if t=='uint32':return 'u32'
    if t=='float64':return 'f64'
    if t in('time.Time','*time.Time'):return 'Option<DateTime<Local>>'
    if t.startswith('[]'):return 'Vec<%s>'%rtype(t[2:])
    if t.startswith('map[string]'):return 'BTreeMap<String, %s>'%rtype(t[11:])
    if t.startswith('*'):return 'Option<%s>'%rtype(t[1:])
    if t.startswith('interface'):return 'serde_json::Value'
    if '.' in t and t.split('.')[0] in PFX:
        r=rname(t)
        if r in names: return r
    return 'serde_json::Value /* %s */'%t
def snake(n):
    s=re.sub(r'([a-z0-9])([A-Z])',r'\1_\2',n); s=re.sub(r'([A-Z]+)([A-Z][a-z])',r'\1_\2',s).lower()
    return {'type':'r#type','ref':'r#ref','final':'r#final','move':'r#move','where':'r#where','in':'r#in','loop':'r#loop','match':'r#match','use':'r#use','mod':'r#mod','fn':'r#fn','as':'r#as','box':'r#box','struct':'r#struct'}.get(s,s)
out=['// Generated from the field layout of upstream\'s aba-app.exe (tools/gentypes.py).','// The window\'s JSON contract: names and omitempty rules as Go writes them.','','#![allow(clippy::struct_excessive_bools)]','','use std::collections::BTreeMap;','','use chrono::{DateTime, Local};','use serde::{Deserialize, Serialize};','','use super::ser::*;','']
for k in sorted(want,key=rname):
    out.append('/// Go: `%s`.'%k)
    out.append('#[derive(Clone, Debug, Default, Serialize, Deserialize)]')
    out.append('#[serde(default)]')
    out.append('pub struct %s {'%rname(k))
    for fn,ft,tag in structs[k]:
        if not fn[0].isupper(): continue
        m=re.search(r'json:"([^"]*)"',tag)
        if k=='appapi.Result' and fn=='Details': jn,opts='details',[]
        elif not m: continue
        else:
            parts=m.group(1).split(','); jn=parts[0]; opts=parts[1:]
        if jn=='-':continue
        rt=rtype(ft); attrs=['rename = "%s"'%jn]
        empty='omitempty' in opts or 'omitzero' in opts
        if ft=='time.Time':
            attrs.append('with = "gotime"' if not (('omitzero' in opts)) else 'with = "gotime"')
            if 'omitzero' in opts: attrs.append('skip_serializing_if = "Option::is_none"')
        elif ft=='*time.Time':
            attrs.append('with = "opt_time"')
            if empty: attrs.append('skip_serializing_if = "Option::is_none"')
        elif empty:
            sk={'String':'String::is_empty','bool':'is_false','i64':'is_zero_i64','u32':'is_zero_u32','f64':'is_zero_f64'}.get(rt)
            if sk is None:
                if rt.startswith('Vec'): sk='Vec::is_empty'
                elif rt.startswith('BTreeMap'): sk='BTreeMap::is_empty'
                elif rt.startswith('Option'): sk='Option::is_none'
            if sk: attrs.append('skip_serializing_if = "%s"'%sk)
        out.append('    #[serde(%s)]'%', '.join(attrs))
        out.append('    pub %s: %s,'%(snake(fn),rt))
    out.append('}');out.append('')
print('\n'.join(out))
