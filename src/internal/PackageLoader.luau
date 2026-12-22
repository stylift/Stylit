local function LOAD(b@PARAMS@)
  local n=blen(b)
  local invalid=false
  if n>67108864 then invalid=true;return end
  local o=@ARTOFF@
  local function need(len) return len>=0 and len<=n-o end
  local function u8() if not need(1) then invalid=true;return 0 end;local v=readu8(b,o);o=o+1;return v end
  local function u16() if not need(2) then invalid=true;return 0 end;local v=readu16(b,o);o=o+2;return v end
  local function u32() if not need(4) then invalid=true;return 0 end;local v=readu32(b,o);o=o+4;return v end
  if @MAGIC@ then invalid=true;return end
  if u16()~=@VERSION@ or u8()~=@SCHEME@ then invalid=true;return end
@BUILD@
  if u32()~=n-35-@ARTOFF@ then invalid=true;return end
  if u32()~=@ENTRY@ or u32()~=@PACKS@ then invalid=true;return end
  local nproto=u32()
  if nproto<1 or nproto>65535 or @ENTRY@>=nproto then invalid=true;return end
  if not need(nproto*14+2) then return end
  local BudgetUsed=nproto*512
  local function BudgetTake(bytes)
    BudgetUsed=BudgetUsed+bytes
    if BudgetUsed>67108864 then invalid=true;return false end
    return true
  end
  local P={}
  local nonces={}
  local keep={}
  local nkall,nuall,ne=0,0,0
  for i=1,nproto do
    local np,va,nr=u8(),u8(),u16()
    if np>nr or va>1 then invalid=true;return end
    local u={}
    local nu=u16();nuall=nuall+nu
    if nuall>1000000 then invalid=true;return end
    if not need(nu*3) or not BudgetTake(nu*64) then return end
    for j=1,nu do local kind,val=u8(),u16();if kind>1 then invalid=true;return end;u[j]={kind,val} end
    local c={}
    local nc=u16();ne=ne+nc
    if ne>=nproto then invalid=true;return end
    if not need(nc*4) or not BudgetTake(nc*8) then return end
    for j=1,nc do local ci=u32();if ci>=nproto then invalid=true;return end;c[j]=ci end
    local k={}
    local nk=u16();nkall=nkall+nk
    if nkall>1000000 then invalid=true;return end
    if not need(nk) or not BudgetTake(nk*192) then return end
    for j=1,nk do
      local tag=u8()
      if tag>@MAXTAG@ then invalid=true;return end
      if tag==4 then k[j]=false else
        local nonce=u32()
        if nonces[nonce] then invalid=true;return end
        nonces[nonce]=true
        local len=u32()
        if @TAGLEN@ then invalid=true;return end
        if not need(len+16) then return end
        @CONSTANT@
        keep[#keep+1]={o,len+16}
        o=o+len+16
      end
    end
    @CODEHEADER@
    local co=o;keep[#keep+1]={o,clen};o=o+clen
    @RECORD@
  end
  local ng=u16();if not need(ng*3) then return end
  local names={}
  for j=1,ng do
    local wr=u8();if wr>2 then invalid=true;return end
    if wr>=2 then
      local sid=u16();if not BudgetTake(80) then return end
      names[j]={wr,sid}
    else
      local len=u32();if not need(len) or not BudgetTake(len+80) then return end
      @NAMEREAD@
      names[j]={wr,val};o=o+len
    end
  end
  if invalid or o~=n then invalid=true;return end
  -- Check topology and capture ownership without recursively walking attacker data.
  local pending,seen={@ENTRY@+1},{}
  local head,visited=1,0
  local child=P[@ENTRY@+1]
  if #child[4]>0 then invalid=true;return end
  while head<=#pending do
    local pi=pending[head];head=head+1
    if seen[pi] then invalid=true;return end
    seen[pi]=true;visited=visited+1
    local proto=P[pi]
    for j=1,#proto[5] do
      local ci=proto[5][j]+1
      local child=P[ci]
      for z=1,#child[4] do
        local de=child[4][z]
        if de[1]<1 then
          if de[2]>=proto[3] then invalid=true;return end
        elseif de[2]>=#proto[4] then invalid=true;return end
      end
      pending[#pending+1]=ci
      if #pending>nproto then invalid=true;return end
    end
  end
  if visited~=nproto then invalid=true;return end
  local pk={@PACKARITIES@}
  for pi=1,nproto do
    local proto=P[pi]
    local nr=proto[3]
    local function reg(r) if r>=nr then invalid=true;return end end
    local function span(r,cnt) if r>nr or (cnt<4294967295 and cnt>nr-r) then invalid=true;return end end
    local function konst(ki) if ki>=#proto[6] or not proto[6][ki+1] then invalid=true;return end end
    local function jump(pc) if pc<1 or pc>proto[8] then invalid=true;return end end
    local function check(op,a,b,c,d)
@CHECKS@
    end
    -- Validate a temporary plaintext instruction at a time. No decoded cache
    -- is filled here; execution retains its lazy, masked instruction cache.
    do
      @VALIDATE@
    end
  end
  -- Resolve host globals only after structural and instruction validation.
  -- Slot-bound read-only stdlib globals (wr==2) resolve directly from SlotSrc
  -- without calling gfenv(0) (preserving Luau SAFEENV/FASTCALL) and scrub their slot.
  local env
  for j=1,ng do
    local wr,val=names[j][1],names[j][2]
    if wr>=2 then
      if SlotSrc then GTAB[j]=SlotSrc[val];SlotSrc[val]=nil end
    else
      if not env then env=gfenv(0) end
      GTAB[j]=env[val]
      if wr>=1 then STAB[j]=function(v) GTAB[j]=v;env[val]=v end end
    end
    names[j]=nil
  end
  @SCRUB@
end
