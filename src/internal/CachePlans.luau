local function CachePlans(Protos,Data,MetaField,PoolField,CodeField)
  local Pos,Bad=1,false
  local function Read()
    local Value,Scale=0,1
    for I=1,5 do
      local Part=sbyte(Data,Pos);Pos=Pos+1
      if not Part or (I==5 and Part>=16) then Bad=true;return 0 end
      Value=Value+(Part%128)*Scale
      if Part<128 then
        if I>1 and Part==0 then Bad=true end
        return Value
      end
      Scale=Scale*128
    end
    Bad=true;return 0
  end
  if Read()~=1 then return false end
  local Count=Read()
  if Bad or Count>#Data then return false end
  local Lists=tnew(Count)
  for I=1,Count do
    local N=Read()
    if Bad or N<1 or N>#Data then return false end
    local List,Previous=tnew(N),0
    for J=1,N do
      local Delta=Read()
      if Bad or Delta<1 then return false end
      Previous=Previous+Delta;if Previous>4294967295 then return false end;List[J]=Previous
    end
    Lists[I]=frz(List)
  end
  local Empty=frz({})
  local Last=frz({true,Empty})
  local N,Pi=Read(),0
  if Bad or N>#Protos then return false end
  for I=1,N do
    local Delta=Read();Pi=Pi+Delta
    if Bad or Delta<1 or Pi>#Protos then return false end
    local P=Protos[Pi]
    local Limit,CodeSize=#P[PoolField],P[CodeField]
    local Plan,Retire,Previous={},{},0
    local Runs=Read()
    if Bad or Runs<1 or Runs>Limit then return false end
    for J=1,Runs do
      local Gap,Length=Read(),Read()
      local Start=Previous+Gap;Previous=Start+Length-1
      if Bad or Gap<1 or Length<1 or Previous>Limit then return false end
      for K=Start,Previous do Plan[K]=true end
    end
    local Records,Pc=Read(),0
    if Bad or Records>CodeSize then return false end
    for J=1,Records do
      local Step,Tag=Read(),Read();Pc=Pc+Step
      if Bad or Step<1 or Pc>CodeSize or Tag<1 or Tag>5 then return false end
      if Tag==1 then Retire[Pc]=Last else
        local Edges,Destination={},0
        for K=1,Tag//2 do
          local Gap,Id=Read(),Read();Destination=Destination+Gap
          local List=Lists[Id]
          if Bad or Gap<1 or Destination>CodeSize or not List or List[#List]>Limit then return false end
          Edges[Destination]=List
        end
        Retire[Pc]=frz({Tag%2==1,frz(Edges)})
      end
    end
    P[MetaField][33],P[MetaField][34]=frz(Plan),frz(Retire)
  end
  return not Bad and Pos==#Data+1
end
