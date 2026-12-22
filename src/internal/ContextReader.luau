local function ContextOpen(CodeData,CodeBase,CodeSize,CodeInv,CodeSalt,CodePerm,CodeMask,CodeSeedColumn)
  local CodeMap={1,2,3,4}
  local CodeRem=CodePerm
  for CodeK=4,2,-1 do
    local CodeSw=CodeRem%CodeK+1
    CodeRem=CodeRem//CodeK
    CodeMap[CodeK],CodeMap[CodeSw]=CodeMap[CodeSw],CodeMap[CodeK]
  end
  local X,L,R,A,Ru=bxor,lshift,rshift,band,readu8
  local CodeState,CodeOffset,CodeInvalid,CodeCompact,CodeBlockState
  return function(CodeQ,CodeInitial,CodePosition,CodeKeep)
    CodeState=CodeInitial;CodeOffset=CodePosition;CodeInvalid=false
    local CodeLength
    if CodeOffset>=CodeSize then CodeInvalid=true;CodeLength=0 else
      CodeState=X(CodeState,L(CodeState,13));CodeState=X(CodeState,R(CodeState,17));CodeState=X(CodeState,L(CodeState,5))
      local CodeCT=Ru(CodeData,CodeBase+CodeOffset);CodeOffset=CodeOffset+1
      CodeLength=X(CodeCT,A(CodeState,255));CodeState=X(CodeState,CodeCT)
    end
    local CodeHeader=CodeLength>=128
    if CodePosition==0 then CodeCompact=CodeHeader end
    if CodeHeader then if not CodeCompact then return end;CodeLength=CodeLength-128 end
    if CodeInvalid or CodeLength<5 or CodeLength>37 or CodeLength>CodeSize-CodeOffset then return end
    local CodeEnd=CodeOffset+CodeLength
    local CodeOpByte
    if CodeOffset>=CodeSize then CodeInvalid=true;CodeOpByte=0 else
      CodeState=X(CodeState,L(CodeState,13));CodeState=X(CodeState,R(CodeState,17));CodeState=X(CodeState,L(CodeState,5))
      local CodeCT=Ru(CodeData,CodeBase+CodeOffset);CodeOffset=CodeOffset+1
      CodeOpByte=X(CodeCT,A(CodeState,255));CodeState=X(CodeState,CodeCT)
    end
    CodeQ[0]=((CodeOpByte-CodeSalt)*CodeInv)%256
    for CodeIndex=1,4 do
      local CodeValue,CodeScale,CodeCount=0,1,0
      repeat
        if CodeOffset>=CodeEnd or CodeCount>=5 then return end
        CodeState=X(CodeState,L(CodeState,13));CodeState=X(CodeState,R(CodeState,17));CodeState=X(CodeState,L(CodeState,5))
        local CodeCT=Ru(CodeData,CodeBase+CodeOffset);CodeOffset=CodeOffset+1
        local CodePart=X(CodeCT,A(CodeState,255));CodeState=X(CodeState,CodeCT)
        CodeCount=CodeCount+1
        if CodeCount==5 and CodePart>=16 then return end
        CodeValue=CodeValue+(CodePart%128)*CodeScale
        if CodePart<128 then
          if CodeCount>1 and CodePart==0 then return end
          break
        end
        CodeScale=CodeScale*128
      until false
      CodeQ[CodeMap[CodeIndex]]=CodeValue
    end
    if CodeCompact and CodeKeep then
      if CodeHeader then
        if CodeMask==nil or CodeSeedColumn==nil then return end
        CodeBlockState=X(CodeQ[CodeSeedColumn],CodeMask)
      else
        if CodeBlockState==nil then return end
        local S=CodeBlockState
        S=X(S,L(S,13));S=X(S,R(S,17));S=X(S,L(S,5))
        CodeQ[0]=X(CodeQ[0],A(S,255));CodeQ[1]=X(CodeQ[1],S)
        S=X(S,L(S,13));S=X(S,R(S,17));S=X(S,L(S,5))
        CodeQ[2]=X(CodeQ[2],S)
        CodeQ[3]=X(CodeQ[3],X(L(S,11),R(S,21)))
        CodeQ[4]=X(CodeQ[4],X(R(S,7),L(S,25)))
        CodeBlockState=S
      end
    end
    local CodeRemain=CodeEnd-CodeOffset
    if CodeCompact then
      CodeQ[5]=nil
      if CodeRemain>0 then
        if CodeHeader or CodeRemain>3 then return end
        local Ref,Scale=0,1
        for I=1,CodeRemain do
          CodeState=X(CodeState,L(CodeState,13));CodeState=X(CodeState,R(CodeState,17));CodeState=X(CodeState,L(CodeState,5))
          local CodeCT=Ru(CodeData,CodeBase+CodeOffset);CodeOffset=CodeOffset+1
          local Part=X(CodeCT,A(CodeState,255));CodeState=X(CodeState,CodeCT)
          if (I<CodeRemain and Part<128) or (I==CodeRemain and (Part>=128 or Part==0)) then return end
          Ref=Ref+(Part%128)*Scale;Scale=Scale*128
        end
        if Ref<1 or Ref>65536 then return end
        if CodeKeep then CodeQ[5]=Ref end
      end
      if CodeInvalid then return end
      return true,CodeState,CodeOffset
    end
    if CodeRemain~=0 and CodeRemain~=16 then return end
    CodeQ[5]=nil
    if CodeKeep and CodeRemain>0 then
      local CodeParts={}
      for CodeIndex=1,16 do
        CodeState=X(CodeState,L(CodeState,13));CodeState=X(CodeState,R(CodeState,17));CodeState=X(CodeState,L(CodeState,5))
        local CodeCT=Ru(CodeData,CodeBase+CodeOffset);CodeOffset=CodeOffset+1
        local CodeB=X(CodeCT,A(CodeState,255));CodeState=X(CodeState,CodeCT)
        CodeParts[CodeIndex]=schar(CodeB)
      end
      CodeQ[5]=concat(CodeParts)
      for CodeIndex=1,16 do CodeParts[CodeIndex]=nil end
    else
      for CodeIndex=1,CodeRemain do
        CodeState=X(CodeState,L(CodeState,13));CodeState=X(CodeState,R(CodeState,17));CodeState=X(CodeState,L(CodeState,5))
        local CodeCT=Ru(CodeData,CodeBase+CodeOffset);CodeOffset=CodeOffset+1
        CodeState=X(CodeState,CodeCT)
      end
      if not CodeKeep then CodeQ[5]=CodeRemain end
    end
    if CodeInvalid then return end
    return true,CodeState,CodeOffset
  end
end
