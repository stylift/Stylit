                              
local LF_ANTI_TAMPER_FLAG;
local LF_ANTI_TAMPER_CHECKPOINT;

if not LF_OBFUSCATED then LF_ANTI_TAMPER_CHECKPOINT = function() end; end;

if not LF_OBFUSCATED then LF_NO_VIRTUALIZE = LF_NO_VIRTUALIZE or function(f)return f end;LF_ENCSTR = function(a) return a; end;LF_ENCNUM = function(f) return f; end;LF_PROTECT_VIRTUALIZE=function(f) return f; end end;

local OnFlag = function() 
	return LF_ANTI_TAMPER_FLAG();
end;

assert(debug,'Debug library is required. please check your LuaU environment.')

local StartFn = function() return getfenv + getfenv;                               end;
local GetLine = function(fn)
	local test,message = pcall(fn);

	if type(message) ~= "string" or test then
		return OnFlag();
	end;

	local line = message:match(":(%d+):");

	if not line then
		return OnFlag();
	end

	return tonumber(line)
end;

local safe_pcall = pcall;
local safe_dinfo = debug.info;
local string_find,string_overflow = string.find,"stack overflow";
local max_stack,maxset,istart,flowstart = 20000,150,1,0;
local safe_sleep,sleepcons,sleeptar = task.wait,15000,5;
local fn_constants = "f";

               
local target,loader = nil;
local loadstacks = flowstart;
local is_setup = false;

loader = LF_NO_VIRTUALIZE(function(...)
	return target(...) , true , {...} , loader;
end);

local IsCHooked = (function(fn)
	                              

	if not is_setup then
		is_setup = true;

		local mainblock = LF_NO_VIRTUALIZE(function()
			for i = istart , (maxset) do
				local o = safe_dinfo(i,fn_constants);

				if not o then
					loadstacks = i + 1;
					break;
				end;
			end;

			for i = istart , max_stack - loadstacks - 1 do
				local ld = loader;

				loader = function(...)
					return ld(...);
				end;
			end;
		end);

		mainblock();
	end;

	target = fn;

	local test , message;

	if fn == getfenv or fn == setfenv then
		test , message = safe_pcall(loader , -1)
	else
		test , message = safe_pcall(loader)
	end

	return not test and string_find(message,string_overflow,1,true);
end);


                          
local is_hooked = function(func , no_call_check)
	if not func then
		return;
	end;

	if IsCHooked(func) then
		return true;
	end;

	local s,l,n,a,a2,f = debug.info(func,'slnaf');

	local state1 = (s ~= "[C]" and s ~= "C") or (l ~= -1) or not n:byte() or f ~= func or a2 ~= true;

	if n:byte() then
		local len = n:len();

		if len < 3 then
			return true;
		end;
	end;

	if not no_call_check then
		local arg1 = (func == getfenv or func == setfenv) and -1 or 5;
		local status,message = pcall(func , arg1 , true , newproxy(true));

		if type(message) == "string" then
			if string.find(message , ":%d+:") then
				return true;
			end;
			local name = string.match(message , "to '([^']+)'") or string.match(message , "in function '([^']+)'") or string.match(message , "calling '([^']+)'")

			if not name or not name:byte() or name ~= n then
				return true;
			end;
		end;

		local rname = debug.info(func,'n');

		if rname ~= n then
			return true;
		end;


	end;

	return state1;
end;

                  
if is_hooked(table.maxn) or
	is_hooked(table.clone) or
	is_hooked(table.freeze) or
	is_hooked(table.move) or
	is_hooked(table.create , true) or
	is_hooked(table.pack , true) or
	is_hooked(table.unpack , true) or
	is_hooked(table.insert) or
	is_hooked(table.remove) or
	is_hooked(table.sort) or
	is_hooked(table.getn) or
	((table.foreach and is_hooked(table.foreach)) or not table.foreach) or
	((table.foreachi and is_hooked(table.foreachi)) or not table.foreachi) or
	is_hooked(table.find) or
	is_hooked(table.concat) then
	return OnFlag();
	else
		LF_ANTI_TAMPER_CHECKPOINT();
end;

                   
if is_hooked(string.len , true) or
	is_hooked(string.byte) or
	is_hooked(string.sub) or
	is_hooked(string.upper , true) or
	is_hooked(string.lower , true) or
	is_hooked(string.match) or
	is_hooked(string.gmatch) or
	is_hooked(string.pack , true) or
	is_hooked(string.packsize , true) or
	is_hooked(string.unpack) or
	is_hooked(string.rep) or
	is_hooked(string.gsub) or
	is_hooked(string.char) or
	is_hooked(string.sub) or
	is_hooked(string.split) or
	is_hooked(string.find) or
	is_hooked(string.reverse , true) then
	return OnFlag();
	else
		LF_ANTI_TAMPER_CHECKPOINT();
end;

                 
if is_hooked(utf8.offset) or
	is_hooked(utf8.codepoint) or 
	is_hooked(utf8.len) or 
	is_hooked(utf8.char) or 
	is_hooked(utf8.codes) or
	is_hooked(utf8.graphemes) or
	is_hooked(utf8.nfcnormalize , true) or
	is_hooked(utf8.nfdnormalize , true) then
	return OnFlag();
	else
		LF_ANTI_TAMPER_CHECKPOINT();
end;

                 
if is_hooked(math.abs) or
	is_hooked(math.cos) or 
	is_hooked(math.deg) or 
	is_hooked(math.sin) or 
	is_hooked(math.log) or
	is_hooked(math.exp) or
	is_hooked(math.map) or
	is_hooked(math.max) or
	is_hooked(math.min) or
	is_hooked(math.pow) or
	is_hooked(math.rad) or
	is_hooked(math.tan) or
	is_hooked(math.acos) or
	is_hooked(math.asin) or
	is_hooked(math.lerp) or
	is_hooked(math.noise) or
	is_hooked(math.randomseed) or
	is_hooked(math.isfinite) or
	is_hooked(math.random , true) or
	is_hooked(math.round) or
	is_hooked(math.frexp) or
	is_hooked(math.ceil) or
	is_hooked(math.sqrt) or
	is_hooked(math.atan2) or
	is_hooked(math.cosh) or
	is_hooked(math.clamp) or
	is_hooked(math.acos) then
	return OnFlag();
	else
		LF_ANTI_TAMPER_CHECKPOINT();
end;

                   
if is_hooked(buffer.len) or
	is_hooked(buffer.copy) or 
	is_hooked(buffer.fill) or 
	is_hooked(buffer.create) or 
	is_hooked(buffer.readi8) or
	is_hooked(buffer.readu8) or
	is_hooked(buffer.readf32) or
	is_hooked(buffer.readi16) or
	is_hooked(buffer.readu32) or
	is_hooked(buffer.readf64) or
	is_hooked(buffer.writeu8) or
	is_hooked(buffer.writei8) or
	is_hooked(buffer.writei16) or
	is_hooked(buffer.writeu32) or
	is_hooked(buffer.writef64) or
	is_hooked(buffer.readbits) or 
	is_hooked(buffer.tostring) or
	is_hooked(buffer.writef32) or
	is_hooked(buffer.writebits) or
	is_hooked(buffer.fromstring) or
	is_hooked(buffer.writestring) then
	return OnFlag();
	else
		LF_ANTI_TAMPER_CHECKPOINT();
end;

                  
local bz = bit32 or bit;
if is_hooked(bz.bor) or
	is_hooked(bz.band) or
	is_hooked(bz.bnot) or
	is_hooked(bz.bxor) or
	is_hooked(bz.btest) or 
	is_hooked(bz.lshift) or
	is_hooked(bz.rshift) or
	is_hooked(bz.countlz) or
	is_hooked(bz.extract) or
	is_hooked(bz.lrotate) or
	is_hooked(bz.replace) or
	is_hooked(bz.arshift) or
	is_hooked(bz.rrotate) or
	is_hooked(bz.byteswap) then
	return OnFlag();
else
	LF_ANTI_TAMPER_CHECKPOINT();
end;

                                   
if is_hooked(next , true) or is_hooked(pcall , true) or is_hooked(setmetatable) or is_hooked(getmetatable) or is_hooked(gcinfo) or is_hooked(pairs) or is_hooked(ipairs) or is_hooked(getfenv) or is_hooked(setfenv) or
	is_hooked(newproxy) or is_hooked(xpcall) or is_hooked(ypcall) or is_hooked(assert) or is_hooked(select) or is_hooked(unpack) or is_hooked(rawlen) or is_hooked(rawequal) or is_hooked(rawget) then
	return OnFlag();
	else
		LF_ANTI_TAMPER_CHECKPOINT();
end;

              
local FirstLineInt,FirstLineExt = debug.info(StartFn,'l'),GetLine(StartFn);

local EndFn = function() return assert + pcall; end;
local EndLineInt,EndLineExt = debug.info(EndFn,'l'),GetLine(EndFn);

local distance = math.abs(EndLineInt - FirstLineExt);

if distance > 2 and LF_OBFUSCATED then                                 
	return OnFlag();
end;

         

local p = {table , math , string , utf8 , buffer , bit32 , debug};
local t = {};

for _,k in next , p do
	if k then
		for l,m in next , k do
			t[#t + 1] = m;
		end;
	end;
end;

local bait = newproxy(true);

getmetatable(bait)[LF_ENCSTR('__index')] = OnFlag; bit32.bxor(1293812,318237128)
getmetatable(bait)[LF_ENCSTR('__newindex')] = OnFlag; bit32.bxor(1293812,318237128)
getmetatable(bait)[LF_ENCSTR('__call')] = OnFlag; bit32.bxor(1293812,318237128)
getmetatable(bait)[LF_ENCSTR('__div')] = OnFlag; bit32.bxor(1293812,318237128)
getmetatable(bait)[LF_ENCSTR('__sub')] = OnFlag; bit32.bxor(1293812,318237128)
getmetatable(bait)[LF_ENCSTR('__tostring')] = OnFlag; bit32.bxor(1293812,318237128)
getmetatable(bait)[LF_ENCSTR('__call')] = OnFlag;bit32.bxor(1293812,318237128)
getmetatable(bait)[LF_ENCSTR('__idiv')] = OnFlag;bit32.bxor(1293812,318237128)
getmetatable(bait)[LF_ENCSTR('__concat')] = OnFlag;bit32.bxor(1293812,318237128)
getmetatable(bait)[LF_ENCSTR('__mul')] = OnFlag;bit32.bxor(1293812,318237128)
getmetatable(bait)[LF_ENCSTR('__add')] = OnFlag;bit32.bxor(1293812,318237128)
getmetatable(bait)[LF_ENCSTR('__eq')] = OnFlag;bit32.bxor(1293812,318237128)
getmetatable(bait)[LF_ENCSTR('__lt')] = OnFlag;bit32.bxor(1293812,318237128)
getmetatable(bait)[LF_ENCSTR('__le')] = OnFlag;bit32.bxor(1293812,318237128)
getmetatable(bait)[LF_ENCSTR('__len')] = OnFlag;bit32.bxor(1293812,318237128)
getmetatable(bait)[LF_ENCSTR('__iter')] = OnFlag;bit32.bxor(1293812,318237128)
getmetatable(bait)[LF_ENCSTR('__metatable')] = OnFlag;bit32.bxor(1293812,318237128)

for i,target in next , t do
	if type(target) == "function" then
		if target == table.pack then
			continue;
		end;

		if isfunctionhooked and isfunctionhooked(target) or (oth and (oth.ishook and oth.ishook(target))) then                              
			return OnFlag();
		end;

		local name,s = debug.info(target,'ns');
		if (name ~= "getmemorycategory" and name ~= "dumpcodesize" and name ~= "resetmemorycategory" and name ~= "fromRGB" and name ~= "fromHSV" and name ~= "profileend" and name ~= "new" and name ~= "fromOffset" and name ~= "fromScale" and name ~= "running") then

			local status,message = pcall(target , bait , bait , {bait});

			if status or (type(message) == "string" and string.find(message , ":%d+:")) then
				return LF_ANTI_TAMPER_FLAG();
			end;
		end;

		local setfenv_ok,setfenv_error = pcall(setfenv , target , {});
		
		if setfenv_ok or setfenv_error ~= LF_ENCSTR("'setfenv' cannot change environment of given object") then
			return LF_ANTI_TAMPER_FLAG();
		end;

		if #name < 1 or s ~= "[C]" then
			return LF_ANTI_TAMPER_FLAG();
		end;
	end;
end;

                          
local nil_probe = nil;
local status,result = pcall(function()
	return nil_probe + 5
end);

if status or type(result) ~= "string" then
	return OnFlag();
elseif not result:find("attempt to perform arithmetic (add) on nil and number",1,true) then
	return OnFlag();
else
	LF_ANTI_TAMPER_CHECKPOINT();
end;

table.concat({"h","e","l","l","o"," s","k","i","d!"});
table.concat({"n","igga"," protection"});
table.concat({"b","ig ","yahu"," protection"});

local ascii = LF_ENCSTR([[                                                                  
                                                                  
                    ====                                          
                ===------=-                                       
               ==-----------=                                     
             ==--------------=                ---==--             
            -=----------------             -----------==          
           =------------------            -------------==         
          --:------------------          ---------------===       
         --::::---------------=          -----------------==      
        --::::::---=-----------=        -------------------=      
        -:::::::-===-----------=      ==-----------------::--     
       --::::::-=**=--------------==--------------------:::::     
      :-:::::=*******+=--------------------------==+==:::::::     
     --::::::******++=-------------------------=+*+*+=:::::::     
     -::::::=+**#%%%%%%%%#--------------------=+******=:::::::    
   :::::::=++**%:::..:=%%%%+---------:=%%%%%%##********+::::::    
  --::::-*****%:.:.....*%%%%*------=*:.. .-%%%%%#******=::::::    
 --::::=******+:....::+%%%%%#-----=*:::....:#%%%%#*****-::::::::  
   ---=******##-::::=%%%%%%%%-----+-:.....:+%%%%%%****  -::::::-- 
       *******#%%%%%%%%%%=:**--==-=*...::-*%%%%%%%#***** --:::::--
       ********%%%%%%%%+=+%===++=++*%%%%%%%%%%--+#*******   ------
         *********%%%%%%*-====+====*#%%%%%%%=::+**********        
            *******+----------------=*%%%%%%%%************        
            ********=---------------------+**************         
            ********* ==-+*=-------------+*************           
              ****     --------------=- **********                
                      --:::::::::::---   *********                
					  wah u luking for?
					  skid?
]]);

if typeof(ascii) == "string" then
	LF_ANTI_TAMPER_CHECKPOINT();
end;

getfenv()['__lf__static__'] = ascii;
getfenv()[LF_ENCSTR('__lf__static__')] = nil;

local lineRegexes = {
	"[:][^%s%S]-([0-9]+)[^%w%W]-[\n\r%:][^%s%S]-",
	"[:]([%d]+)[\n\r%:]",
	":[^%u%U]-(%d+)[^%w%W]-[\n%:\r]",
	"[:][^%c%C]*([0-9]+)[^%s%S]-[%:\n\r][^%c%C]?"
};
local syntheticCases = {
	{
		e = "LocalScript:44: attempt to index boolean with number",
		b = "44"
	},
	{
		e = "LocalScript:36: attempt to perform arithmetic (mod) on boolean and thread",
		b = "36"
	},
	{
		e = "cNsFMgptSkDn:42: attempt to perform arithmetic (pow) on string and table",
		b = "42"
	},
	{
		e = "stdin:111: attempt to index number with table",
		b = "111"
	}
}

local eqScratch = {}
local strictEqual = LF_PROTECT_VIRTUALIZE(function(a, b)
	if a == nil or b == nil then
		return a == b
	end
	if a ~= a then
		return false
	end
	eqScratch[a] = true
	local matched = (eqScratch[b] == true);
	eqScratch[a] = nil
	return matched
end)

for _, testCase in next , (syntheticCases) do
	for rIdx, pat in next  , (lineRegexes) do
		local matched = string.match(testCase.e, pat)
		if not strictEqual(matched, testCase.b) then
			return LF_ANTI_TAMPER_FLAG();
		end
	end
end

local _assert = assert;

local buffer_check = LF_PROTECT_VIRTUALIZE(function()
	local buf = buffer.create(555)
	_assert(buffer.len(buf) == 555)
	buffer.writestring(buf, 0, "123456")
	_assert(buffer.readstring(buf, 0, 6) == "123456")
	buffer.writei8(buf, 10, -76)
	buffer.writeu8(buf, 11, 555)
	buffer.writei16(buf, 12, -1234)
	buffer.writeu16(buf, 14, 52121)
	buffer.writei32(buf, 16, -123456)
	buffer.writeu32(buf, 20, 123456789)
	buffer.writef32(buf, 24, 3.25)
	buffer.writef64(buf, 55, 6.666666666666)
	_assert(buffer.readi8(buf, 10) == -76)
	_assert(buffer.readu8(buf, 11) == 43)
	_assert(buffer.readi16(buf, 12) == -1234)
	_assert(buffer.readu16(buf, 14) == 52121)
	_assert(buffer.readi32(buf, 16) == -123456)
	_assert(buffer.readu32(buf, 20) == 123456789)
	_assert(buffer.readf32(buf, 24) == 3.25)
	_assert(buffer.readf64(buf, 55) == 6.666666666666)
end);

local strd,blick = pcall(buffer_check);

if not strd then
	return LF_ANTI_TAMPER_FLAG();
end

--[[CUSTOM_ANTI_TAMPER]]

return LF_ANTI_TAMPER_KEY
