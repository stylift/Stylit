-- First call per closure only; no temporary keys, proxy or per-call list.
local TableMeta,TableFrozen,TableSet,TableCall=gm,isfrz,sm,safe_call
local TableSeen=sm({},{[__LF_TABLE_WEAK_MODE()]=__LF_TABLE_WEAK_KEYS()})

local function TableReset(T,Fields)
 -- Optional VM caches are absent until their first use.
 if T==nil then return true end
 -- Batch records without allocating a list or invoking a Lua helper per field.
 for Index=0,Fields and #Fields or 0 do
  local Value=T
  if Index>0 then Value=T[Fields[Index]] end
  if Value~=nil then
   if Bty(Value)~=TyTb then Guard[1]=true;return false end
   -- Always reset mutable records, even if a metatable query conceals the hook.
   -- Frozen records cannot be reset; an existing metatable is rejected below.
   if not TableFrozen(Value) and not TableCall(TableSet,Value,nil) then Guard[1]=true;return false end
   if TableMeta(Value)~=nil then Guard[1]=true;return false end
  end
 end
 return true
end

local TableProtoFields=frz({__LF_TABLE_PROTO_FIELDS()})
local TableMetaFields=frz({__LF_TABLE_META_FIELDS()})
local function TableProtoReset(proto)
 -- Only known VM records: never recurse into guest values or their metatables.
 if not TableReset(proto,TableProtoFields) then return false end
 local M=proto[14]
 if not M then Guard[1]=true;return false end
 return TableReset(M,TableMetaFields)
end
