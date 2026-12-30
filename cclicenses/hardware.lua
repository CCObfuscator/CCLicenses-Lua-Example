-- CC-HWID: identifies this computer by several independent parts instead of a single value.
--
-- Each part is hashed together with the application name, so serial numbers never leave the computer.
-- The server recognises the computer while most of its parts are the same: a new disk, more memory or
-- a reinstalled system do not need a reset. Nothing is stored on the computer, so there is nothing to
-- delete to look like a new one. It does not need administrator rights.

local sha2 = require("cclicenses.sha2")
local system = require("cclicenses.system")

-- code = how many values are kept. The codes and these limits are fixed by the server.
local LIMITS = { sm = 1, bb = 1, dk = 3, rm = 4, cp = 1, gp = 2, mc = 3, os = 1 }

-- Many boards leave texts such as "Default string": they would be equal on thousands of computers.
local PLACEHOLDERS = {
  "^TOBEFILLED", "^DEFAULTSTRING$", "^SYSTEMSERIALNUMBER$", "^BOARDSERIAL", "^BASEBOARDSERIAL", "^MOTHERBOARDSERIAL",
  "^SERIALNUMBER$", "^NONE$", "^NOTSPECIFIED$", "^NOTAPPLICABLE$", "^NOTAVAILABLE$", "^NOTPROVIDED$", "^UNKNOWN$",
  "^INVALID$", "^EMPTY$", "^OEM$", "^0?123456789", "^03000200040005000006000700080009$",
}
local VIRTUAL_MAKERS = { ["005056"] = true, ["000C29"] = true, ["000569"] = true, ["080027"] = true, ["00155D"] = true, ["001C42"] = true }

-- Windows answers through CIM.
local WINDOWS = [[
$ErrorActionPreference = 'SilentlyContinue'
Get-CimInstance Win32_ComputerSystemProduct | % { 'sm=' + $_.UUID.Replace('-', '') }
Get-CimInstance Win32_BaseBoard | % { 'bb=' + $_.Product + '|' + $_.SerialNumber }
Get-CimInstance Win32_Processor | select -First 1 | % { 'cp=' + $_.ProcessorId + '|' + $_.Name }
Get-CimInstance Win32_PhysicalMemory | % { 'rm=' + $_.PartNumber + '|' + $_.SerialNumber }
Get-CimInstance Win32_DiskDrive | ? { $_.InterfaceType -ne 'USB' -and $_.PNPDeviceID -notlike 'USB*' } | % { 'dk=' + $_.SerialNumber }
Get-CimInstance Win32_VideoController | ? PNPDeviceID -like 'PCI*' | % { 'gp=' + $_.PNPDeviceID.Split('\')[1] }
Get-CimInstance Win32_NetworkAdapter -Filter 'PhysicalAdapter = TRUE' | ? MACAddress | % { 'mc=' + $_.MACAddress.Replace(':', '') }
'os=' + (Get-ItemProperty HKLM:\SOFTWARE\Microsoft\Cryptography).MachineGuid
]]

-- The UUID and the serial of the board can only be read by root; without them the other parts are enough.
-- In a container, share the file of the host: docker run -v /etc/machine-id:/etc/machine-id:ro
local LINUX = [[
d=/sys/class/dmi/id
echo "sm=$(cat $d/product_uuid | tr -d -)"
echo "bb=$(cat $d/board_name)|$(cat $d/board_serial)"
ls /dev/disk/by-id | grep -E '^(nvme|ata|scsi|virtio)-' | grep -vE '^(nvme|ata|scsi|virtio)-(eui|nvme)|-part[0-9]+$' | sed 's/^/dk=/'
sed -n 's/^model name[^:]*: */cp=/p' /proc/cpuinfo | head -n 1
for p in /sys/bus/pci/devices/*; do case "$(cat $p/class)" in 0x03*) echo "gp=$(cat $p/vendor)$(cat $p/device)$(cat $p/subsystem_device)";; esac; done
for c in /sys/class/net/*/address; do echo "mc=$(tr -d : < $c)"; done
echo "os=$(cat /etc/machine-id || hostname)"
]]

local MAC = [=[
/usr/sbin/ioreg -rd1 -c IOPlatformExpertDevice | sed -n 's/.*"IOPlatformUUID" = "\(.*\)"/sm=\1/p; s/.*"IOPlatformSerialNumber" = "\(.*\)"/bb=\1/p'
echo "cp=$(/usr/sbin/sysctl -n machdep.cpu.brand_string)"
/sbin/ifconfig | sed -n 's/^[[:space:]]*ether \([0-9a-f:]*\).*/\1/p' | tr -d : | sed 's/^/mc=/'
]=]

local function is_real(value)
  local serial = value:match("[^|]*$"):gsub("[^A-Z0-9]", "")
  if #serial < 4 or serial == serial:sub(1, 1):rep(#serial) then return false end
  for _, pattern in ipairs(PLACEHOLDERS) do
    if serial:find(pattern) then return false end
  end
  return true
end

-- Random addresses (second bit of the first byte) and virtual machine adapters change too often.
local function is_physical_card(mac)
  return #mac == 12 and not mac:find("%X") and tonumber(mac:sub(1, 2), 16) & 3 == 0 and not VIRTUAL_MAKERS[mac:sub(1, 6)]
end

return function(app_name)
  local output
  if system.windows then
    output = system.powershell(WINDOWS)
  else
    local is_mac = system.run("uname"):find("Darwin")
    output = system.run("exec 2>/dev/null\n" .. (is_mac and MAC or LINUX))
  end

  local found, codes = {}, {}
  for code, value in output:gmatch("(%l%l)=([^\r\n]*)") do
    value = value:gsub("%s+", " "):gsub("^ ", ""):gsub(" $", ""):upper()
    if LIMITS[code] and is_real(value) and (code ~= "mc" or is_physical_card(value)) then
      local part = code .. sha2.sha256_hex(table.concat({ "cchwid1", app_name, code, value }, "\n")):sub(1, 20)
      if not found[code] then
        found[code] = {}
        codes[#codes + 1] = code
      end
      if not found[code][part] then
        found[code][part] = true
        table.insert(found[code], part)
      end
    end
  end

  local id = { "cch1" }
  table.sort(codes)
  for _, code in ipairs(codes) do
    table.sort(found[code])
    table.move(found[code], 1, math.min(#found[code], LIMITS[code]), #id + 1, id)
  end
  return table.concat(id, ".")
end
