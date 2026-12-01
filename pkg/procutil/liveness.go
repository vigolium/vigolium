package procutil

// errnoAccessDenied is the Windows ERROR_ACCESS_DENIED code.
const errnoAccessDenied = 5

// openErrMeansAlive reports whether failing to open a process for a query
// still proves it exists. The system refuses with access-denied only for a
// process that is there (one owned by another account, or a protected
// service); every other failure, an invalid pid above all, means there is no
// such process. This mirrors the unix check, where EPERM counts as alive.
func openErrMeansAlive(errno uintptr) bool { return errno == errnoAccessDenied }
