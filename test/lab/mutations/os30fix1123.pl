# Break checks for fix-os30-1123: a pool member pulled from the running box keeps the name zpool lists it
# by when no disk has taken that name (A-3151), and a refusal fw-platform gives on its standard error reaches
# the operator (A-3150). Run with MUTATIONS=os30fix1123 perl test/lab/mutate.pl. All run as unit tests.
[
 { name => "a pulled member is renamed to its number though no disk has its name", file => "image/fwplatform/namereuse.go", unit => "./image/fwplatform",
   from => ' || !here(partDisk(f[0])) {', to => ' {',
   test => 'TestAPulledMemberKeepsItsNameWhenNoDiskTookIt' },
 { name => "a reused name is no longer told from the dead member", file => "image/fwplatform/namereuse.go", unit => "./image/fwplatform",
   from => ' || !here(partDisk(f[0])) {', to => ' || here(partDisk(f[0])) {',
   test => 'TestAPulledMemberKeepsItsNameWhenNoDiskTookIt|TestAReusedNameIsToldFromTheDeadMember' },
 { name => "fw-platform's standard error is dropped from a refused action", file => "internal/recon/disk/pool_actions.go", unit => "./internal/recon/disk",
   from => "\tif errors.As(err, &ee) {\n\t\tif t := strings.TrimSpace(string(ee.Stderr)); t != \"\" {",
   to => "\tif errors.As(err, &ee) && false {\n\t\tif t := strings.TrimSpace(string(ee.Stderr)); t != \"\" {",
   test => 'TestFWPlatformRefusalCarriesItsReason' },
 { name => "lastLine says stdout's last line over the reason on stderr", file => "internal/recon/disk/disk.go", unit => "./internal/recon/disk",
   from => 'if errors.As(err, &ee) && strings.TrimSpace(string(ee.Stderr)) != "" {', to => 'if errors.As(err, &ee) && false {',
   test => 'TestFWPlatformRefusalCarriesItsReason' },
]
