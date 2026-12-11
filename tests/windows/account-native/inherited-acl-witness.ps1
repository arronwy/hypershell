# Win11 diagnostic for object-only ACL updates, not an end-to-end Legacy test.
# Run as a normal user in a disposable guest; only a fresh GUID-named temp tree is touched.
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
public static class HsAclWitness {
 [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
 private static extern SafeFileHandle CreateFile(string name, uint access, uint share, IntPtr sd, uint disp, uint flags, IntPtr t);
 [DllImport("advapi32.dll")]
 private static extern uint SetSecurityInfo(SafeFileHandle handle, int type, uint sec, IntPtr owner, IntPtr group, byte[] dacl, IntPtr sacl);
 [DllImport("ntdll.dll")] private static extern int NtSetSecurityObject(SafeFileHandle handle,uint sec,byte[] sd);
 public static void NativeSet(string p, byte[] sd, uint sec, uint access) {
   using(var h=CreateFile(p,access,3,IntPtr.Zero,3,0x02200000,IntPtr.Zero)) {
     if(h.IsInvalid) throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
     int code=NtSetSecurityObject(h,sec,sd); if(code<0) throw new Exception(String.Format("NTSTATUS 0x{0:x8}",code));
   }
 }
 public static void Set(string p, byte[] onlyDacl, uint sec, uint access) {
   using(var h=CreateFile(p,access,3,IntPtr.Zero,3,0x02200000,IntPtr.Zero)) {
     if(h.IsInvalid) throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
     var result=SetSecurityInfo(h,1,sec,IntPtr.Zero,IntPtr.Zero,onlyDacl,IntPtr.Zero);
     if(result!=0) throw new System.ComponentModel.Win32Exception((int)result);
   }
 }
}
'@
function blob($d) {
 $b=[byte[]]::new($d.DiscretionaryAcl.BinaryLength)
 $d.DiscretionaryAcl.GetBinaryForm($b,0)
 return ,$b
}
function sdblob($d) {
 $b=[byte[]]::new($d.BinaryLength)
 $d.GetBinaryForm($b,0)
 # NTFS stores AUTO_INHERITED only if AUTO_INHERIT_REQ is presented too.
 $ctrl=[BitConverter]::ToUInt16($b,2)
 if ($ctrl -band 0x400) {
  [BitConverter]::GetBytes([uint16]($ctrl -bor 0x100)).CopyTo($b,2)
 }
 return ,$b
}
function sddl($p) { (Get-Acl -LiteralPath $p).Sddl }
$root=Join-Path ([IO.Path]::GetTempPath()) ('hs-acl-inherit-'+[guid]::NewGuid().ToString('N'))
$root=[IO.Directory]::CreateDirectory($root).FullName
try {
 foreach($config in @(@('ordinary-inheritance',$false),@('auto-inherited',$true))) {
  $p=[IO.Directory]::CreateDirectory((Join-Path $root $config[0])).FullName
  $child=[IO.Directory]::CreateDirectory((Join-Path $p 'child')).FullName
  $sibling=[IO.Directory]::CreateDirectory((Join-Path $root ('sibling-'+$config[0]))).FullName
  if($config[1]) {
   $seed=[Security.AccessControl.RawSecurityDescriptor]::new((sddl $p))
   [HsAclWitness]::Set($p,(blob $seed),4,[uint32]0x02000000)
  }
  $parentBefore=sddl $root; $before=sddl $p; $childBefore=sddl $child; $siblingBefore=sddl $sibling
  $old=[Security.AccessControl.RawSecurityDescriptor]::new($before)
  if($old.ControlFlags -band [Security.AccessControl.ControlFlags]::DiscretionaryAclProtected) {throw 'test input must be inherited'}
  if(-not ($old.DiscretionaryAcl | Where-Object { ($_.AceFlags.value__ -band 0x10) -ne 0 })) {throw 'test input needs at least one inherited ACE'}
  $next=[Security.AccessControl.RawSecurityDescriptor]::new($before)
  $sid=[Security.Principal.SecurityIdentifier]::new('S-1-5-21-991031-995701-994921-12345')
  $ace=[Security.AccessControl.CommonAce]::new([Security.AccessControl.AceFlags]::None,[Security.AccessControl.AceQualifier]::AccessDenied,2,$sid,$false,$null)
  $next.DiscretionaryAcl.InsertAce(0,$ace)
  [HsAclWitness]::NativeSet($p,(sdblob $next),[uint32]4,[uint32]0x00060080)
  $changed=sddl $p
  $newChild=[IO.Directory]::CreateDirectory((Join-Path $p 'newchild')).FullName
  $duringNew=sddl $newChild
  $duringChild=sddl $child
  $duringParent=sddl $root
  [HsAclWitness]::NativeSet($p,(sdblob $old),[uint32]4,[uint32]0x00060080)
  $result=[pscustomobject]@{mode=$config[0];owner=[bool]($before -match '^O:'); markerInstalled=$changed.Contains($sid.Value); restoredExactly=((sddl $p) -ceq $before); preexistingChildUnchanged=($duringChild -ceq $childBefore -and (sddl $child) -ceq $childBefore); newChildNoTemporaryAce=(-not $duringNew.Contains($sid.Value)); newChildUnchanged=((sddl $newChild) -ceq $duringNew); outsideUnchanged=($duringParent -ceq $parentBefore -and (sddl $root) -ceq $parentBefore -and (sddl $sibling) -ceq $siblingBefore); before=$old.ControlFlags.ToString(); after=([Security.AccessControl.RawSecurityDescriptor]::new((sddl $p))).ControlFlags.ToString(); during=([Security.AccessControl.RawSecurityDescriptor]::new($changed)).ControlFlags.ToString()}
  $result | ConvertTo-Json -Compress
  foreach($key in 'markerInstalled','restoredExactly','preexistingChildUnchanged','newChildNoTemporaryAce','newChildUnchanged','outsideUnchanged') {
   if(-not $result.$key) { throw ("inherited ACL witness failed: " + $key) }
  }
  if($result.before -cne $result.during) { throw 'temporary ACL changed inheritance control bits' }
 }
} finally {
 Remove-Item -LiteralPath $root -Recurse -Force
}
