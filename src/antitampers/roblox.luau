                             

local LF_ANTI_TAMPER_FLAG;
local LF_ANTI_TAMPER_CHECKPOINT;

if not LF_OBFUSCATED then LF_ANTI_TAMPER_CHECKPOINT = function() end; end;

if not LF_OBFUSCATED then STYLIT_DEBUG_ = error; LF_NO_VIRTUALIZE = LF_NO_VIRTUALIZE or function(f)return f end;LF_ENCSTR = function(a) return a; end;LF_ENCNUM = function(f) return f; end;LF_PROTECT_VIRTUALIZE=function(f) return f; end end;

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
	is_hooked(table.clone) or is_hooked(table.freeze) or is_hooked(table.move) or
	is_hooked(table.create , true) or is_hooked(table.pack , true) or is_hooked(table.unpack , true) or
	is_hooked(table.insert) or is_hooked(table.remove) or is_hooked(table.sort) or
	is_hooked(table.getn) or ((table.foreach and is_hooked(table.foreach)) or not table.foreach) or ((table.foreachi and is_hooked(table.foreachi)) or not table.foreachi) or
	is_hooked(table.find) or
	is_hooked(table.concat) then
	return OnFlag();
else
	LF_ANTI_TAMPER_CHECKPOINT();
end;

safe_sleep();

                   
if is_hooked(string.len , true) or
	is_hooked(string.byte) or is_hooked(string.sub) or is_hooked(string.upper , true) or
	is_hooked(string.lower , true) or is_hooked(string.match) or is_hooked(string.gmatch) or
	is_hooked(string.pack , true) or is_hooked(string.packsize , true) or is_hooked(string.unpack) or
	is_hooked(string.rep) or is_hooked(string.gsub) or is_hooked(string.char) or
	is_hooked(string.sub) or is_hooked(string.split) or is_hooked(string.find) or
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
	is_hooked(buffer.writeu8) or
	is_hooked(buffer.writei8) or
	is_hooked(buffer.writei16) or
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
	return LF_ANTI_TAMPER_FLAG();
else
	LF_ANTI_TAMPER_CHECKPOINT();
end;

                                   
if is_hooked(next , true) or is_hooked(pcall , true) or is_hooked(setmetatable) or is_hooked(getmetatable) or is_hooked(gcinfo) or is_hooked(pairs) or is_hooked(ipairs) or is_hooked(getfenv) or is_hooked(setfenv) or
	is_hooked(newproxy) or is_hooked(xpcall) or is_hooked(ypcall) or is_hooked(assert) or is_hooked(select) or is_hooked(unpack) or is_hooked(rawlen) or is_hooked(rawequal) or is_hooked(rawget) then
	return LF_ANTI_TAMPER_FLAG();
else
	LF_ANTI_TAMPER_CHECKPOINT();
end;

              
local FirstLineInt,FirstLineExt = debug.info(StartFn,'l'),GetLine(StartFn);

local EndFn = function() return assert + pcall; end;
local EndLineInt,EndLineExt = debug.info(EndFn,'l'),GetLine(EndFn);

local distance = math.abs(EndLineInt - FirstLineExt);

if distance > 2 and LF_OBFUSCATED then                                 
	return LF_ANTI_TAMPER_FLAG();
else
	LF_ANTI_TAMPER_CHECKPOINT();
end;

         

local p = {table , math , string , utf8 , buffer , bit32 , debug , CFrame , Vector3 , Vector2 , Vector2int16, Vector3int16 , UDim, UDim2 , Path2DControlPoint , PathWaypoint , Color3 , ColorSequence,ColorSequenceKeypoint,Content,Font,OverlapParams,Random,Ray,RaycastParams,Rect,Region3,Region3int16,RotationCurveKey};
local t = {};

for _,k in next , p do
	if k then
		for l,m in next , k do
			t[#t + 1] = m;
		end;
	end;
end;

safe_sleep();
local point_count = #t;

local bcount = 0;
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
	bcount += 1;
	if type(target) == "function" then
		if target == table.pack then
			continue;
		end;

		if isfunctionhooked and isfunctionhooked(target) or (oth and (oth.ishook and oth.ishook(target))) then                              
			return LF_ANTI_TAMPER_FLAG();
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

if bcount ~= point_count then
	return LF_ANTI_TAMPER_FLAG();
end;

t[1] = nil;
t[2] = nil;

                          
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


                                    
                                                                
local ATM_CHECK_TEST = LF_PROTECT_VIRTUALIZE(function(test)
	local ok, valid = pcall(test);
	return ok and valid == true;
end);

local AIM_CHECK_FN = function(fn)
	local s,n,l = debug.info(fn,'snl');
	if s == "[C]" and #n > 0 and l == -1 then
		return true;
	end;
end;
LF_ANTI_TAMPER_CHECKPOINT();


                               
if not ATM_CHECK_TEST(function()
		local service = game:GetService("RunService");
		if ((typeof(service) ~= "Instance" or service.ClassName ~= "RunService") or (type(service.IsClient) ~= "function")) or ((type(service.IsServer) ~= "function") or (type(service.IsStudio) ~= "function")) then return false; end;
		do
			if not (type(service:IsStudio()) == "boolean") then return false; end;
		end;
		if (type(service.BindToRenderStep) ~= "function") or (type(service.UnbindFromRenderStep) ~= "function") then return false; end;
		return true;
	end) then
	return LF_ANTI_TAMPER_FLAG();
end;
LF_ANTI_TAMPER_CHECKPOINT();

if not ATM_CHECK_TEST(function()
		local service = game:GetService("TweenService");
		if ((typeof(service) ~= "Instance" or service.ClassName ~= "TweenService") or (type(service.Create) ~= "function")) or (type(service.GetValue) ~= "function") then return false; end;
		do
			if not (service:GetValue(0.25, Enum.EasingStyle.Linear, Enum.EasingDirection.In) == 0.25) then return false; end;
		end;
		if type(service.SmoothDamp) ~= "function" then return false; end;
		do
			local a, b = service:SmoothDamp(0, 1, 0, 0.5, 10, 0.1);
			if not (type(a) == "number" and type(b) == "number" and a >= 0 and a <= 1) then return false; end;
		end;
		return true;
	end) then
	return LF_ANTI_TAMPER_FLAG();
end;
LF_ANTI_TAMPER_CHECKPOINT();

if not ATM_CHECK_TEST(function()
		local service = game:GetService("HttpService");
		if (typeof(service) ~= "Instance" or service.ClassName ~= "HttpService") or (type(service.JSONEncode) ~= "function") then return false; end;
		do
			if not (service:JSONEncode({1, 2, 3}) == "[1,2,3]") then return false; end;
		end;
		if type(service.JSONDecode) ~= "function" then return false; end;
		do
			local v = service:JSONDecode("[1,2,3]");
			if not (type(v) == "table" and #v == 3 and v[1] == 1 and v[3] == 3) then return false; end;
		end;
		if type(service.GenerateGUID) ~= "function" then return false; end;
		do
			local v = service:GenerateGUID(false);
			if not (type(v) == "string" and #v == 36) then return false; end;
		end;
		if type(service.UrlEncode) ~= "function" then return false; end;
		do
			if not (service:UrlEncode("a/b") == "a%2Fb") then return false; end;
		end;
		return true;
	end) then
	return LF_ANTI_TAMPER_FLAG();
end;

LF_ANTI_TAMPER_CHECKPOINT();

                          
if not ATM_CHECK_TEST(function()
		local service = game:GetService("Stats");
		if (typeof(service) ~= "Instance" or service.ClassName ~= "Stats") or (type(service.GetTotalMemoryUsageMb) ~= "function") then return false; end;
		do
			if not (type(service:GetTotalMemoryUsageMb()) == "number") then return false; end;
		end;
		if type(service.GetMemoryUsageMbForTag) ~= "function" then return false; end;
		do
			if not (type(service:GetMemoryUsageMbForTag(Enum.DeveloperMemoryTag.LuaHeap)) == "number") then return false; end;
		end;
		return true;
	end) then
	return LF_ANTI_TAMPER_FLAG();
end;

LF_ANTI_TAMPER_CHECKPOINT();

                                       
if not ATM_CHECK_TEST(function()
		local folder = Instance.new("Folder");
		local child = Instance.new("Folder", folder);
		child.Name = "Child";
		local valid = folder:FindFirstChild("Child") == child;
		folder:Destroy();
		if not valid then return false; end;
		local event = Instance.new("BindableEvent");
		local signal = event.Event;
		local connection = signal:Connect(function() end);
		valid = typeof(signal) == "RBXScriptSignal"
			and typeof(connection) == "RBXScriptConnection" and connection.Connected;
		connection:Disconnect();
		valid = valid and not connection.Connected;
		event:Destroy();
		return valid;
	end) then
	return LF_ANTI_TAMPER_FLAG();
end;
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

local _Vector3,_CFrame,_Enum,_UDim,_UDim2,_Path2DControlPoint,_Instance,_pcall,_type,_setmetatable = Vector3,CFrame,Enum,UDim,UDim2,Path2DControlPoint,Instance,pcall,type,setmetatable;

local runDepthTrap = LF_PROTECT_VIRTUALIZE(function()
	local depth = 0
	local hitOverflow = false
	local reachedNearLimit = false
	local trap
	trap = _setmetatable({}, {
		__index = function(self, k)
			depth = depth + 1
			return self[k]
		end
	})
	local ok, err = _pcall(function()
		return trap.probe
	end)
	if not ok and _type(err) == "string" and string.match(err, "C stack overflow") then
		hitOverflow = true
	end
	if depth >= 195 and depth <= 200 then
		reachedNearLimit = true
	end
	if not hitOverflow or not reachedNearLimit then
		return LF_ANTI_TAMPER_FLAG();
	end
end);

local secondary = LF_PROTECT_VIRTUALIZE(function()
	local _rng = Random.new()
	local v1 = _Vector3.new(0.6523413612, 0.765475362345425, 0.642564252452462)
	local v2 = _Vector3.new(0.3412423524652, 0.6546573452525, 0.76463563576252)
	local vx = _Vector3.new(1, 0, 0)
	local vy = _Vector3.new(0, 1, 0)
	local vz = _Vector3.new(0, 0, 1)
	local _cf0 = _CFrame.new()
	local _cf1 = _CFrame.new(v1)
	local _cf2 = _CFrame.Angles(0.675364367252452, 0.65356234636732352, 0.754364356236326252)
	local _cf3 = _CFrame.new(v1, v1 + v2)
	local _cf4 = _CFrame.new(v1.X, v1.Y, v1.Z)
	local _cf5 = _CFrame.new(v1.X, v1.Y, v1.Z, 0, 0, 0, 1)
	local _cf6 = _CFrame.new(v1.X, v1.Y, v1.Z, 1, 0, 0, 0, 1, 0, 0, 0, 1)
	local _cf7 = _CFrame.lookAt(v1, v1 + v2, vy)
	local _cf8 = _CFrame.lookAlong(v1, v2, vy)
	local _cf9 = _CFrame.fromEulerAnglesXYZ(0.23423523626542356, 0.764573556235252, 0.76423526375)
	local _cf10 = _CFrame.fromEulerAnglesYXZ(0.754625252452, 0.7865745734252, 0.74245245235256)
	local _cf11 = _CFrame.fromOrientation(0.765474764674, 0.875735252562, 0.36352356264643)
	local _cf12 = _CFrame.fromAxisAngle(v2.Unit, 0.891254905004683)
	local _cf13 = _CFrame.fromRotationBetweenVectors(vx, vy)
	local _cf14 = _CFrame.fromMatrix(v1, vx, vy, vz)
	local _cf15 = _CFrame.fromEulerAngles(0.2352636234733, 0.65325263262562, 0.65436356736326, _Enum.RotationOrder.XYZ)
	local _vAxis = _Vector3.FromAxis(_Enum.Axis.X)
	local _vNorm = _Vector3.FromNormalId(_Enum.NormalId.Top)
	local _u1 = _UDim.new(-0.470874796341637, -73)
	local _u2 = _UDim.new(0.592610552644922, -49)
	local _u3 = _UDim2.new(-0.458704198416633, -21, -0.394705872668002, 26)
	local _u4 = _UDim2.new(-0.660087528928417, 27, 0.745120929818651, -82)
	local pPos1 = _UDim2.new(0.175013443148309, 6, 0.093327655492006, 2)
	local pTan1 = _UDim2.new(0.113841221202438, 16, 0.085653950029788, 27)
	local pPos3 = _UDim2.new(0.809715438733208, 139, 0.696588463236816, 187)
end);

LF_ANTI_TAMPER_CHECKPOINT();
for i,v in next , t do
	t[i] = nil;
end

table.clear(t);

local pathsc, path_compile = pcall(function()
	return game:GetService('PathfindingService');
end);

if not pathsc then
	return LF_ANTI_TAMPER_FLAG();
end;

local bnx,path_control = pcall(function()
	return path_compile:CreatePath({
		AgentRadius = 2.0,
		AgentHeight = 5.0,
		AgentCanJump = true,
	});
end);

if not bnx then
	return LF_ANTI_TAMPER_FLAG();
else
	LF_ANTI_TAMPER_CHECKPOINT();
end;

local compute_tick = tick();
local path_result = pcall(function()
	return path_control:ComputeAsync(Vector3.new(math.random(-155,155),math.random(-155,155),math.random(-155,155)), Vector3.new(math.random(-155,155),math.random(-155,155),math.random(-155,155)))
end);

if path_result then
	if path_control.Status == Enum.PathStatus.Success then
		local waypoints = path_control:GetWaypoints();
		for i,v in next , waypoints do
			if typeof(v) ~= "PathWaypoint" or typeof(v.Position) ~= "Vector3" or typeof(v.Label) ~= "string" then
				return LF_ANTI_TAMPER_FLAG();
			end;
		end;
	end;
end;

path_control:Destroy();

local find,FindFirstChild = pcall(function()
	return game.FindFirstChild;
end);

if not find or not FindFirstChild then
	return LF_ANTI_TAMPER_FLAG()
end;

if is_hooked(FindFirstChild, true) then
	return LF_ANTI_TAMPER_FLAG()
else
	LF_ANTI_TAMPER_CHECKPOINT();
end;

local qd,QueryDescendants = pcall(function()
	return game.QueryDescendants;
end);

if not qd or not QueryDescendants then
	return LF_ANTI_TAMPER_FLAG()
end;

if is_hooked(QueryDescendants, true) then
	return LF_ANTI_TAMPER_FLAG()
end;

local sa,SetAttribute = pcall(function()
	return game.SetAttribute;
end);

if not sa or not SetAttribute then
	return LF_ANTI_TAMPER_FLAG()
end;

if is_hooked(SetAttribute, true) then
	return LF_ANTI_TAMPER_FLAG()
end;

local gc,GetChildren = pcall(function()
	return game.GetChildren;
end);

if not gc or not GetChildren then
	return LF_ANTI_TAMPER_FLAG()
else
	LF_ANTI_TAMPER_CHECKPOINT();
end;

if is_hooked(GetChildren, true) then
	return LF_ANTI_TAMPER_FLAG()
end;

local kmv,kill = gcinfo,game;
if LF_NO_VIRTUALIZE(function() return not (gcinfo() == kmv(kill)); end)() then
	return LF_ANTI_TAMPER_FLAG();
end;

local arss,ApplyRecommendedStreamingSettings = pcall(function()
	return workspace.ApplyRecommendedStreamingSettings;
end);

if not arss or not ApplyRecommendedStreamingSettings then
	return LF_ANTI_TAMPER_FLAG()
end;

if is_hooked(ApplyRecommendedStreamingSettings, true) then
	return LF_ANTI_TAMPER_FLAG()
end;

local ghql,GetHarmonyQualityLevel = pcall(function()
	return game:GetService('Stats').GetHarmonyQualityLevel;
end);

if not ghql or not GetHarmonyQualityLevel then
	return LF_ANTI_TAMPER_FLAG()
else
	LF_ANTI_TAMPER_CHECKPOINT();
end;

if is_hooked(GetHarmonyQualityLevel, true) then
	return LF_ANTI_TAMPER_FLAG()
end;

local bts = coroutine.create(function()
	runDepthTrap();
	secondary();
end);

local exOk, exErr = coroutine.resume(bts)
if exOk then
	LF_ANTI_TAMPER_CHECKPOINT();
else
	if not LF_OBFUSCATED then
		STYLIT_DEBUG_()
	end
end;

local __index,__newindex,__namecall;
local safegame = game;
local safe_debug_info = debug.info;
local constant2,constantfunc = 2,'f';
local syncconstant1 = 9;
local syncconstant2 = ":3";
local aliveplr = game:GetService('Players');

xpcall(LF_NO_VIRTUALIZE(function(...)
	return safegame[syncconstant1] , ... , true , setmetatable;
end),LF_NO_VIRTUALIZE(function()
	__index = safe_debug_info(constant2,constantfunc);
end));

xpcall(LF_NO_VIRTUALIZE(function(...)
	safegame[syncconstant2] = safegame;
	return {...} , false , setmetatable, CFrame;
end),LF_NO_VIRTUALIZE(function()
	__newindex = safe_debug_info(constant2,constantfunc);
end));

xpcall(LF_NO_VIRTUALIZE(function(...)
	return safegame:zBt({...} , true , compute_tick , aliveplr) , true;
end),LF_NO_VIRTUALIZE(function()
	__namecall = safe_debug_info(constant2,constantfunc);
end));

if debug.info(__index,'s') ~= "[C]" or debug.info(__newindex,'s') ~= "[C]" or debug.info(__namecall,'s') ~= "[C]" then
	return LF_ANTI_TAMPER_FLAG();
end;

                       
if math.random(1,2) == 1 then
	local test = Instance.new('Fire');
	local firename = __index(test,'Name');
	if firename ~= "Fire" then
		return LF_ANTI_TAMPER_FLAG();
	end;
	test:Destroy();
else
	local test = Instance.new('Motor6D');
	local firename = __index(test,'C0');
	if typeof(firename) ~= "CFrame" then
		return LF_ANTI_TAMPER_FLAG();
	end;
	test:Destroy();
end;

LF_ANTI_TAMPER_CHECKPOINT();

                          
if math.random(1,2) == 1 then
	local test = Instance.new('AlignPosition');
	local k,m = pcall(function()
		return __newindex(test,'Color',BrickColor.Black());
	end);
	if not k or test.Color ~= BrickColor.Black() then
		return LF_ANTI_TAMPER_FLAG();
	end;
	__newindex(test,'Enabled',true);
	if not test.Enabled then
		return LF_ANTI_TAMPER_FLAG();
	end;
	test:Destroy();
else
	local test = Instance.new('AudioDeviceInput');
	local k,m = pcall(function()
		return __newindex(test,'AccessType',Enum.AccessModifierType.Deny);
	end);
	if not k or test.AccessType ~= Enum.AccessModifierType.Deny then
		return LF_ANTI_TAMPER_FLAG();
	end;
	test:Destroy();
end;

LF_ANTI_TAMPER_CHECKPOINT();

if getmetatable(game) ~= "The metatable is locked" then
	return LF_ANTI_TAMPER_FLAG();
else
	LF_ANTI_TAMPER_CHECKPOINT();
end;

                      
local f1 = Instance.new('Folder');
local f2 = Instance.new('Folder',f1);
local ctx = Instance.new('Accessory',f2);
local mkz = Instance.new('AngularVelocity',f1);

ctx.Name = "1";
mkz.Name = "0";

if FindFirstChild(f1, "1" ,true) ~= ctx then
	return LF_ANTI_TAMPER_FLAG();
end;

if FindFirstChild(f1, "0") ~= mkz then
	return LF_ANTI_TAMPER_FLAG();
end;

f1:Destroy();
f2:Destroy();
ctx:Destroy();
mkz:Destroy();

local syn_check = LF_PROTECT_VIRTUALIZE(function(target)
	local b1,b2,b3,b4,b6 = utf8.codepoint(target,1,5)

	if b3 == 48 and b4 == 48 and b6 == 48 then
		return false;
	end;

	return true;
end);

local memory = tostring({});

if not syn_check(memory:sub(8)) then
	return LF_ANTI_TAMPER_FLAG();
else
	LF_ANTI_TAMPER_CHECKPOINT();
end;

local memory2 = tostring(function() end);

if not syn_check(memory2:sub(11)) then
	return LF_ANTI_TAMPER_FLAG();
else
	LF_ANTI_TAMPER_CHECKPOINT();
end;

local memory3 = tostring(buffer.fromstring("LNX"));

if not syn_check(memory3:sub(9)) then
	return LF_ANTI_TAMPER_FLAG();
else
	LF_ANTI_TAMPER_CHECKPOINT();
end;

local memory4 = tostring(SharedTable.new());

if not syn_check(memory4:sub(14)) then
	return LF_ANTI_TAMPER_FLAG();
else
	LF_ANTI_TAMPER_CHECKPOINT();
end;

local memory5 = tostring(task.spawn(function() end));

if not syn_check(memory5:sub(9)) then
	return LF_ANTI_TAMPER_FLAG();
else
	LF_ANTI_TAMPER_CHECKPOINT();
end;

local memory6 = tostring(function() end);

if not syn_check(memory6:sub(11)) then
	return LF_ANTI_TAMPER_FLAG();
else
	LF_ANTI_TAMPER_CHECKPOINT();
end;

local memory7 = tostring(newproxy());

if not syn_check(memory7:sub(11)) then
	return LF_ANTI_TAMPER_FLAG();
else
	LF_ANTI_TAMPER_CHECKPOINT();
end;

local memor8 = tostring(newproxy(true));

if not syn_check(memor8:sub(11)) then
	return LF_ANTI_TAMPER_FLAG();
else
	LF_ANTI_TAMPER_CHECKPOINT();
	
end;

local part = Instance.new('Part');
if not InstanceHandle or not InstanceHandle.new then
	return LF_ANTI_TAMPER_FLAG();
else
	LF_ANTI_TAMPER_CHECKPOINT();
end;

if  strictEqual(select(2,pcall(utf8.codepoint,true)) , "invalid argument #1 to 'codepoint' (string expected, got boolean)") then
	LF_ANTI_TAMPER_CHECKPOINT();
elseif not LF_OBFUSCATED then
	STYLIT_DEBUG_();
end

if strictEqual(select(2,pcall(Vector3.new,true,false,0)) , Vector3.zero) then
	LF_ANTI_TAMPER_CHECKPOINT();
elseif not LF_OBFUSCATED then
	STYLIT_DEBUG_();
end

if strictEqual(select(2,pcall(CFrame.lookAlong,true,0)) , "invalid argument #1 to 'lookAlong' (Vector3 expected, got boolean)") then
	LF_ANTI_TAMPER_CHECKPOINT();
elseif not LF_OBFUSCATED then
	STYLIT_DEBUG_();
end

if strictEqual(select(2,pcall(game.GetService,true,0)) , "Expected ':' not '.' calling member function GetService") then
	LF_ANTI_TAMPER_CHECKPOINT();
elseif not LF_OBFUSCATED then
	STYLIT_DEBUG_();
end

local instanc_handle = InstanceHandle.new(part);

if not strictEqual(typeof(instanc_handle) , "InstanceHandle") then
	return LF_ANTI_TAMPER_FLAG();
end;

if instanc_handle:Get() ~= part then
	return LF_ANTI_TAMPER_FLAG();
end;

part:Destroy();

if workspace.FindFirstChild ~= game.FindFirstChild then
	return LF_ANTI_TAMPER_FLAG();
end;

if workspace.QueryDescendants ~= game.QueryDescendants then
	return LF_ANTI_TAMPER_FLAG();
end;

if workspace.GetChildren ~= game.GetChildren then
	return LF_ANTI_TAMPER_FLAG();
end;

if _VERSION ~= "Luau" then
	return LF_ANTI_TAMPER_FLAG();
end

if _G == getfenv() then
	return LF_ANTI_TAMPER_FLAG();
end

if Version() ~= version() or loadstring == print or print == error or warn == print then
	return LF_ANTI_TAMPER_FLAG();
end

local status,ida = pcall(function()
	workspace.FindFirstChild(game , "", bait);
	workspace.FindFirstDescendant(game ,'', bait);
	workspace.FindFirstAncestor(game ,'', bait);
	workspace.FindFirstChildOfClass(game ,'',bait);
	workspace.FindFirstChildWhichIsA(game ,'', bait);
	workspace.FindFirstAncestorWhichIsA(game ,'', bait);
end);

if ida == LF_ENCSTR("Unable to cast null to bool") then
	LF_ANTI_TAMPER_CHECKPOINT();
else
	if not LF_OBFUSCATED then
		STYLIT_DEBUG_();
	end
end;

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

if load or loadstring then
	local mall,bool = pcall(function()
		return (load or loadstring)(LF_ENCSTR("\nlocal _1=debug.info(function() end,'l');\n\nlocal _2=debug.info(function() end,'l');return _1==_2;"))();
	end);
	if mall and bool then                       
		return LF_ANTI_TAMPER_FLAG();
	else
		if (mall == false and bool == LF_ENCSTR("loadstring() is not available")) or (mall == true and bool == false) then
			LF_ANTI_TAMPER_CHECKPOINT();
		else
			if not LF_OBFUSCATED then
				STYLIT_DEBUG_();
			end
		end;
	end;
	local s,n = debug.info((load or loadstring),'sn');
	if s ~= "[C]" then
		return LF_ANTI_TAMPER_FLAG();
	end;
	if n == "loadstring" or n == "load" then
		LF_ANTI_TAMPER_CHECKPOINT();
	else
		if not LF_OBFUSCATED then
			STYLIT_DEBUG_();
		end
	end;
	if mall then                    
		local metatable_name = "x"..tostring(math.random(100,100000));
		local bytetest = "x"..tostring(math.random(100,100000));
		local bytegame = "x"..tostring(math.random(100,100000));
		local arg = "x"..tostring(math.random(100,100000));
		local btc = "x"..tostring(math.random(100,100000));
		local src = `--[=[{ascii}]=]\nlocal {btc}=...;return {metatable_name}(\{\},\{__call=function(_,{arg})return {arg}+{bytetest}+{bytegame}.PlaceId-{bytegame}.CreatorId+{btc};end\})`;
		local fn = (loadstring or load)(src);
		local byte_target = math.random(400,800);
		local byte_target2 = math.random(400,800);
		setfenv(fn, {
			[metatable_name] = setmetatable,
			[bytetest] = byte_target,
			[bytegame] = game,
		});
		local result = math.floor(fn(byte_target)(byte_target2));
		local hash = math.floor(byte_target2+byte_target+game.PlaceId-game.CreatorId+byte_target);
		getfenv()['__lf__static__'] = ascii;
		getfenv()[LF_ENCSTR('__lf__static__')] = nil;
		getfenv()['__lf__static__'] = result;
		getfenv()[LF_ENCSTR('__lf__static__')] = nil;
		getfenv()['__lf__static__'] = hash;
		getfenv()[LF_ENCSTR('__lf__static__')] = nil;
	end;
	LF_ANTI_TAMPER_CHECKPOINT();
else
	return LF_ANTI_TAMPER_FLAG();
end;

pcall(function()
	workspace:FindFirstChild(ascii,true);
end);

local ATM_ENV_MUTABLE = LF_PROTECT_VIRTUALIZE(function(fn)
	local ok, message = pcall(setfenv, fn, {});
	local b = "'setfenv' cannot change environment of given object";
	return ok or not strictEqual(message , b) or message ~= b;
end);

if ATM_ENV_MUTABLE(FindFirstChild) then
	return LF_ANTI_TAMPER_FLAG();
end

if ATM_ENV_MUTABLE(GetHarmonyQualityLevel) then
	return LF_ANTI_TAMPER_FLAG();
end

if ATM_ENV_MUTABLE(__index) then
	return LF_ANTI_TAMPER_FLAG();
end

if ATM_ENV_MUTABLE(__namecall) then
	return LF_ANTI_TAMPER_FLAG();
end

if ATM_ENV_MUTABLE(__newindex) then
	return LF_ANTI_TAMPER_FLAG();
end

if ATM_ENV_MUTABLE(game.GetService) then
	return LF_ANTI_TAMPER_FLAG();
end

if ATM_ENV_MUTABLE(game.GetChildren) then
	return LF_ANTI_TAMPER_FLAG();
end

if ATM_ENV_MUTABLE(game.FindFirstDescendant) then
	return LF_ANTI_TAMPER_FLAG();
end

if ATM_ENV_MUTABLE(game.IsLoaded) then
	return LF_ANTI_TAMPER_FLAG();
end

if ATM_ENV_MUTABLE(CFrame.new) then
	return LF_ANTI_TAMPER_FLAG();
end

if ATM_ENV_MUTABLE(CFrame.identity.ToOrientation) then
	return LF_ANTI_TAMPER_FLAG();
end

if ATM_ENV_MUTABLE(CFrame.identity.Inverse) then
	return LF_ANTI_TAMPER_FLAG();
end

if ATM_ENV_MUTABLE(CFrame.identity.ToAxisAngle) then
	return LF_ANTI_TAMPER_FLAG();
end

if ATM_ENV_MUTABLE(Vector3.zero.Cross) then
	return LF_ANTI_TAMPER_FLAG();
end

if ATM_ENV_MUTABLE(Vector3.zero.Angle) then
	return LF_ANTI_TAMPER_FLAG();
end;

if ATM_ENV_MUTABLE(Path2DControlPoint.new) then
	return LF_ANTI_TAMPER_FLAG();
end

if ATM_ENV_MUTABLE(ValueCurveKey.new) then
	return LF_ANTI_TAMPER_FLAG();
end;

local flag = false;
local Fnkey = 98837813 + math.random(9089,1998323);

local ATM_CHECK_DATATYPES = LF_PROTECT_VIRTUALIZE(function(fnkey)
	if fnkey == Fnkey then
		LF_ANTI_TAMPER_CHECKPOINT();
	end;
	local hash_encodebyte1 = 0

	hash_encodebyte1 += Vector2.new(3, 4).Magnitude
	hash_encodebyte1 += Vector3.new(3, 4, 5).Magnitude
	hash_encodebyte1 += Vector2int16.new(125, 250).X
	hash_encodebyte1 += Vector3int16.new(125, 250, 500).Z
	hash_encodebyte1 += CFrame.new(10, 20, 30):Inverse().Position.Y
	hash_encodebyte1 += UDim.new(0.5, 125).Offset
	hash_encodebyte1 += UDim2.fromOffset(125, 250).Y.Offset
	hash_encodebyte1 += Rect.new(10, 20, 100, 200).Width
	hash_encodebyte1 += Ray.new(Vector3.zero, Vector3.new(1, 2, 3)).Direction.Magnitude
	hash_encodebyte1 += Region3.new(Vector3.zero, Vector3.new(10, 20, 30)).Size.Y
	hash_encodebyte1 += Region3int16.new(Vector3int16.new(0, 0, 0), Vector3int16.new(10, 20, 30)).Max.Z
	hash_encodebyte1 += Color3.fromRGB(125, 250, 100).R
	hash_encodebyte1 += BrickColor.new("Bright red").Number
	hash_encodebyte1 += ColorSequence.new(Color3.new(1, 0, 0)).Keypoints[1].Value.R
	hash_encodebyte1 += ColorSequenceKeypoint.new(0.5, Color3.new(1, 0, 0)).Time
	hash_encodebyte1 += NumberRange.new(10, 20).Max
	hash_encodebyte1 += NumberSequence.new(125).Keypoints[1].Value
	hash_encodebyte1 += NumberSequenceKeypoint.new(0.5, 10, 2).Envelope
	hash_encodebyte1 += TweenInfo.new(15).Time
	hash_encodebyte1 += PhysicalProperties.new(1, 0.5, 0.5).Density
	hash_encodebyte1 += buffer.len(buffer.create(128))
	hash_encodebyte1 += vector.magnitude(vector.create(3, 4, 5));
	hash_encodebyte1 += Vector3.new(993,81295,1925):Angle(Vector3.new(02,58185,2985),Vector3.new(912,58,-51));
	hash_encodebyte1 += Vector2.new(-391895,92985):Dot(Vector2.new(998,-195,982));
	hash_encodebyte1 += CFrame.new(12561,-126412,75316):ToObjectSpace(CFrame.new(99912,-9925,98532)):ToEulerAnglesXYZ();
	hash_encodebyte1 += vector.normalize(vector.create(-921,59928,2015)).y;
	hash_encodebyte1 += Vector2int16.new(245,-915).X;
	LF_ANTI_TAMPER_CHECKPOINT();
	hash_encodebyte1 += Vector3int16.new(-915,245,991).Y;
	hash_encodebyte1 += UDim.new(1,1).Offset;
	hash_encodebyte1 += UDim2.new(1,0.1,1,0.1).X.Scale;
	hash_encodebyte1 += PathWaypoint.new(Vector3.new(29125,-12924,664),Enum.PathWaypointAction.Walk,"lnx").Position:Cross(Vector3.new(918,-1295,1259)).Magnitude;
	hash_encodebyte1 += #Color3.fromRGB(12,52,159):ToHex();
	hash_encodebyte1 += Path2DControlPoint.new(UDim2.fromScale(0.1, 0.5),
		UDim2.fromScale(0, 0),
		UDim2.fromScale(0.15, -0.2)).LeftTangent.Width.Offset;
	hash_encodebyte1 += buffer.len(buffer.fromstring("\0\6\8\2\5\7"));
	hash_encodebyte1 += buffer.len(buffer.create(128));
	hash_encodebyte1 += NumberRange.new(1).Min;
	hash_encodebyte1 += NumberSequence.new(1).Keypoints[1].Time;
	hash_encodebyte1 += NumberSequenceKeypoint.new(1,1,1).Envelope;
	hash_encodebyte1 += NumberSequenceKeypoint.new(1,1,1).Time;
	hash_encodebyte1 += ColorSequence.new(Color3.fromRGB(291,395,19)).Keypoints[1].Time;
	hash_encodebyte1 += Region3.new(Vector3.new(18984,129,-9129),Vector3.new(1992,-1295,2885)):ExpandToGrid(100).CFrame:ToAxisAngle().X;
	hash_encodebyte1 += Region3int16.new(Vector3int16.new(14,-95,12),Vector3int16.new(-105,219,125)).Min.Z;
	hash_encodebyte1 += Rect.new(10, 20, 100, 200).Min.X;
	hash_encodebyte1 += math.round(CFrame.fromRotationBetweenVectors(Vector3.new(512,582,102),Vector3.new(-925,2521,9182)):Lerp(CFrame.new(1,1,1),.25):Orthonormalize():GetComponents());
	hash_encodebyte1 += RotationCurveKey.new(1,CFrame.new(12,592,-15),Enum.KeyInterpolationMode.Cubic).Time;
	hash_encodebyte1 += RotationCurveKey.new(1,CFrame.new(9921,95787,-19289),Enum.KeyInterpolationMode.Linear).RightTangent;
	hash_encodebyte1 += RotationCurveKey.new(1,CFrame.new(814,-98915,288),Enum.KeyInterpolationMode.Constant).LeftTangent;

	return math.floor(hash_encodebyte1);
end);

local prototype_runner = coroutine.create(ATM_CHECK_DATATYPES);
local result_mc,rl = coroutine.resume(prototype_runner , Fnkey);

if result_mc and rl == LF_ENCNUM(-362271900) then
	LF_ANTI_TAMPER_CHECKPOINT();
else
	flag = true;
end;

if flag then
	if not LF_OBFUSCATED then
		STYLIT_DEBUG_();
	end;
	flag = false;
else
	LF_ANTI_TAMPER_CHECKPOINT();
end;

do
	local b = buffer.create(8)
	local byte = math.random(10000,1000000);
	buffer.writeu32(b, 0, byte + LF_ENCNUM(98234))
	buffer.writei32(b, 4, -byte)
	if typeof(b) ~= "buffer"
		or buffer.len(b) ~= 8
		or buffer.readu32(b, 0) ~= byte + 98234
		or buffer.readi32(b, 4) ~= -byte
	then
		return LF_ANTI_TAMPER_FLAG()
	end
end

do
	local s = SharedTable.new()
	s.Value = 5551
	if typeof(s) ~= "SharedTable"
		or s.Value ~= 5551
		or SharedTable.size(s) ~= 1
	then
		return LF_ANTI_TAMPER_FLAG()
	end
end

do
	local r1 = Random.new(8721876)
	local r2 = Random.new(8721876)
	if typeof(r1) ~= "Random"
		or r1:NextInteger(1, 100000) ~= r2:NextInteger(1, 100000)
		or r1:NextNumber() ~= r2:NextNumber()
	then
		return LF_ANTI_TAMPER_FLAG()
	end
end;

local cbx = debug.traceback();
local __,msg = pcall(StartFn);

if string.find(cbx,":/",1,true) or string.find(cbx,":\\",1,true) or string.find(msg,":/",1,true) or string.find(msg,":\\",1,true) then
	return LF_ANTI_TAMPER_FLAG()
else
	LF_ANTI_TAMPER_CHECKPOINT();
end;

local debugtest,mcs = pcall(function()
	return workspace:GetDebugId(10)
end);

if not debugtest and not string.find(mcs,"The current thread cannot call 'GetDebugId'",1,true) then
	return LF_ANTI_TAMPER_FLAG();
elseif debugtest and #mcs < 1 then
	return LF_ANTI_TAMPER_FLAG();
end;

if typeof(workspace:GetPhysicsThrottling()) ~= "number" then
	return LF_ANTI_TAMPER_FLAG()
else
	local s,n = debug.info(workspace.GetPhysicsThrottling,'sn');
	if s ~= "[C]" or #n <= 1 then
		return LF_ANTI_TAMPER_FLAG()
	end;
end;

local secondCheck = LF_PROTECT_VIRTUALIZE(function()
	                                                
	                                                                         
	local L_char = math.round(math.cosh(Vector3.new(531,-421,742):Dot(Vector3.new(0.01,0.01,0.01))) - 2431);       
	local u_char = CFrame.new(CFrame.new(92,512,512):VectorToWorldSpace(Vector3.new(56123,526,1055)):Abs():Cross(Vector3.new(938,928,333))).Z - 51588639;       
	local a_char = math.round(math.tanh(Vector3.new(1024,1024,1024):Dot(Vector3.new(0.01,0.01,0.01))) - -96);      
	local f_char = UDim2.new(1,923,1,398):Lerp(UDim2.fromOffset(923,8951),.25).Height.Offset - 2434;        
	local u_char2 = buffer.len(
		game:GetService('EncodingService'):CompressBuffer(buffer.fromstring("<:3"),Enum.CompressionAlgorithm.Zstd,1)
	) - -105;       
	local r_char = math.round(Color3.fromRGB(51,255,89):GetContrastingColor(Color3.fromHSV(0.3,0.5,0.1)):GetContrastRatio(Color3.fromRGB(33,99,11))) - -112;      
	if L_char == 76 then
		LF_ANTI_TAMPER_CHECKPOINT();
	elseif not LF_OBFUSCATED then
		STYLIT_DEBUG_();
	end;
	if u_char == 117 then
		LF_ANTI_TAMPER_CHECKPOINT();
	elseif not LF_OBFUSCATED then
		STYLIT_DEBUG_();
	end;
	if a_char == 97 then
		LF_ANTI_TAMPER_CHECKPOINT();
	elseif not LF_OBFUSCATED then
		STYLIT_DEBUG_();
	end;
	if f_char == 102 then
		LF_ANTI_TAMPER_CHECKPOINT();
	elseif not LF_OBFUSCATED then
		STYLIT_DEBUG_();
	end;
	if u_char2 == 117 then
		LF_ANTI_TAMPER_CHECKPOINT();
	elseif not LF_OBFUSCATED then
		STYLIT_DEBUG_();
	end;
	if r_char == 114 then
		LF_ANTI_TAMPER_CHECKPOINT();
	elseif not LF_OBFUSCATED then
		STYLIT_DEBUG_();
	end;
	local str_test1 = string.char(L_char,u_char,a_char,f_char,u_char2,r_char);
	local str_test2 = utf8.char(L_char,u_char,a_char,f_char,u_char2,r_char);
	if str_test1 == LF_ENCSTR("Luafur") and str_test2 == LF_ENCSTR("Luafur") and str_test2 == str_test1 then
		LF_ANTI_TAMPER_CHECKPOINT();
	elseif not LF_OBFUSCATED then
		STYLIT_DEBUG_();
	end;
	str_test2 = "";
	str_test1 = "";
end);

pcall(secondCheck);

--[[CUSTOM_ANTI_TAMPER]]

return LF_ANTI_TAMPER_KEY;
