//
//  SoftwareUpdate.cpp
//  RestrictEvents
//
//  Copyright © 2021 vit9696. All rights reserved.
//

#include <Headers/plugin_start.hpp>
#include <Headers/kern_api.hpp>
#include <Headers/kern_user.hpp>

#include "SoftwareUpdate.hpp"

/**
 
 Non-Apple hardware or unsupported Apple hardware often has to be spoofed to gibraltar models to support new hardware and macOS versions.
 For example, MacPro5,1 becomes MacPro7,1 or some AMI machine can become iMacPro1,1:
 
 {
  'AllowSameBuildVersion': 'false',
  'AllowSameRestoreVersion': 'false',
  'AssetAudience': '...',
  'AssetType': 'com.apple.MobileAsset.MacSoftwareUpdate',
  'BaseUrl': 'https://mesu.apple.com/assets/macos/',
  'BuildVersion': '21A5534d',
  'ClientData': {'AllowXmlFallback': 'false', 'DeviceAccessClient': 'softwareupdated'},
  'ClientVersion': 2,
  'DelayRequested': 'false',
  'DeviceCheck': 'Background',
  'DeviceName': 'Mac',
  'DeviceOSData': {},
  'HWModelStr': 'Mac-27AD2F918AE68F61',
  'InternalBuild': 'false',
  'NoFallback': 'true',
  'Nonce': '...',
  'ProductType': 'MacPro5,1',
  'ProductVersion': '12.0',
  'RestoreVersion': '21.1.534.5.4,0',
  'ScanRequestCount': 1,
  'SessionId': '...',
  'Supervised': 'false',
  'TrainName': 'StarBravoSeed'
 }
 
 Currently Pallas will not provide updates to any machine with gibraltar ProductType but non-ap (e.g. J137AP) and non-VMM HWModelStr.
 To workaround this issue we hook sysctls used by softwareupdated and com.apple.Mobile to report VMM-x86_64 in HWModelStr.
 The VMM model is chosen if the hypervisor sysctl returns true.
**/

bool revassetIsSet;
bool revsbvmmIsSet;

static struct sysctl_oid_iterator sysctl_oid_iterator_begin(struct sysctl_oid_list *l) {
	struct sysctl_oid_iterator it = { };
	struct sysctl_oid *a = SLIST_FIRST(l);

	if (a == NULL) {
		return it;
	}

	if (a->oid_number == OID_MUTABLE_ANCHOR) {
		it.a = SLIST_NEXT(a, oid_link);
		it.b = SLIST_FIRST((struct sysctl_oid_list *)a->oid_arg1);
	} else {
		it.a = a;
	}
	return it;
}

static struct sysctl_oid *sysctl_oid_iterator_next_system_order(struct sysctl_oid_iterator *it) {
	struct sysctl_oid *a = it->a;
	struct sysctl_oid *b = it->b;

	if (a) {
		it->a = SLIST_NEXT(a, oid_link);
		return a;
	}

	if (b) {
		it->b = SLIST_NEXT(b, oid_link);
		return b;
	}

	return NULL;
}

static sysctl_oid *sysctl_by_name(sysctl_oid_list *sysctl_children, const char *orgname) {
	char named[64];
	strlcpy(named, orgname, sizeof(named));
	char *name = named;
	
	struct sysctl_oid_iterator it;
	struct sysctl_oid *oidp;
	char *p;
	char i;

	p = name + strlen(name) - 1;
	if (*p == '.') {
		*p = '\0';
	}

	size_t len = 0;

	for (p = name; *p && *p != '.'; p++);
	i = *p;
	if (i == '.') {
		*p = '\0';
	}

	it = sysctl_oid_iterator_begin(sysctl_children);
	oidp = sysctl_oid_iterator_next_system_order(&it);

	while (oidp && len < CTL_MAXNAME) {
		if (strcmp(name, oidp->oid_name)) {
			oidp = sysctl_oid_iterator_next_system_order(&it);
			continue;
		}
		len++;

		if (i == '\0') {
			return oidp;
		}

		if ((oidp->oid_kind & CTLTYPE) != CTLTYPE_NODE) {
			break;
		}

		if (oidp->oid_handler) {
			break;
		}

		it = sysctl_oid_iterator_begin((struct sysctl_oid_list *)oidp->oid_arg1);
		oidp = sysctl_oid_iterator_next_system_order(&it);

		*p = i; /* restore */
		name = p + 1;
		for (p = name; *p && *p != '.'; p++);
		i = *p;
		if (i == '.') {
			*p = '\0';
		}
	}
	return nullptr;
}

static mach_vm_address_t org_sysctl_vmm_present;
static char *(*org_proc_best_name)(proc_t);

static bool hasPrefix(const char *str, const char *prefix) {
	return strncmp(str, prefix, strlen(prefix)) == 0;
}

/**
 *  Check for userspace OS updaters and installers. The short name is limited to 16 characters (MAXCOMLEN).
 */
static bool isUpdaterProcess(const char *procname, proc_t proc) {
	if (strcmp(procname, "softwareupdated") == 0 ||
		strcmp(procname, "osinstallersetup") == 0) // Primarily for 'Install macOS.app'
		return true;

	if (strcmp(procname, "com.apple.Mobile") != 0)
		return false;

	// Use the long name to exclude unrelated services when it is available.
	const char *name = org_proc_best_name ? org_proc_best_name(proc) : nullptr;
	if (!name || !hasPrefix(name, "com.apple.Mobile") || name[strlen("com.apple.Mobile")] == '\0')
		return true;
	return hasPrefix(name, "com.apple.MobileSoftwareUpdate") || hasPrefix(name, "com.apple.MobileAsset");
}

static int my_sysctl_vmm_present(__unused struct sysctl_oid *oidp, __unused void *arg1, int arg2, struct sysctl_req *req) {
	// Always return 1 in recovery/installers
	bool present = revsbvmmIsSet && (lilu.getRunMode() & LiluAPI::RunningInstallerRecovery) != 0;
	if (!present) {
		char procname[64] {};
		proc_name(proc_pid(req->p), procname, sizeof(procname));
		// SYSLOG("supd", "\n\n\n\nsoftwareupdated vmm_present %d - >>> %s <<<<\n\n\n\n", arg2, procname);
		present = revsbvmmIsSet && isUpdaterProcess(procname, req->p);
		if (!present && revassetIsSet && hasPrefix(procname, "AssetCache")) {
			int hv_vmm_present_off = 0;
			return SYSCTL_OUT(req, &hv_vmm_present_off, sizeof(hv_vmm_present_off));
		}
	}

	if (present) {
		int hv_vmm_present_on = 1;
		return SYSCTL_OUT(req, &hv_vmm_present_on, sizeof(hv_vmm_present_on));
	}

	return FunctionCast(my_sysctl_vmm_present, org_sysctl_vmm_present)(oidp, arg1, arg2, req);
}


static mach_vm_address_t org_sysctl_f16c;
static int my_sysctl_f16c(__unused struct sysctl_oid *oidp, void *arg1, int arg2, struct sysctl_req *req) {
	// Strip F16C bit from arg1
	// Ref: https://github.com/apple-oss-distributions/xnu/blob/xnu-8020.101.4/bsd/kern/kern_mib.c#L935-L946
	constexpr uintptr_t keepMask = ~static_cast<uintptr_t>(kHasF16C);
	static_assert((keepMask >> 32) == UINT32_MAX, "Preserve the upper CPU capability bits");

	arg1 = reinterpret_cast<void *>(reinterpret_cast<uintptr_t>(arg1) & keepMask);
	return FunctionCast(my_sysctl_f16c, org_sysctl_f16c)(oidp, arg1, arg2, req);
}


static void routeSysctl(KernelPatcher &patcher, const char *name, sysctl_handler_t handler, mach_vm_address_t &original) {
	auto children = reinterpret_cast<sysctl_oid_list *>(patcher.solveSymbol(KernelPatcher::KernelID, "_sysctl__children"));
	if (!children) {
		SYSLOG("supd", "failed to resolve _sysctl__children for %s", name);
		patcher.clearError();
		return;
	}

	// The sysctl tree lock is private to XNU.
	auto oid = sysctl_by_name(children, name);
	if (!oid || !oid->oid_handler) {
		SYSLOG("supd", "failed to resolve %s sysctl handler", name);
		return;
	}

	// Lilu publishes the original handler before activating the route.
	KernelPatcher::RouteRequest route {nullptr, handler, original};
	route.from = reinterpret_cast<mach_vm_address_t>(oid->oid_handler);
	patcher.clearError();
	if (!patcher.routeMultipleLong(KernelPatcher::KernelID, &route, 1) ||
		patcher.getError() != KernelPatcher::Error::NoError || !original) {
		SYSLOG("supd", "failed to route %s sysctl", name);
		patcher.clearError();
	}
}

void rerouteHvVmm(KernelPatcher &patcher) {
	if (revsbvmmIsSet) {
		org_proc_best_name = reinterpret_cast<decltype(org_proc_best_name)>(patcher.solveSymbol(KernelPatcher::KernelID, "_proc_best_name"));
		if (!org_proc_best_name) patcher.clearError();
	}
	routeSysctl(patcher, "kern.hv_vmm_present", my_sysctl_vmm_present, org_sysctl_vmm_present);
}

void reroutef16c(KernelPatcher &patcher) {
	routeSysctl(patcher, "hw.optional.f16c", my_sysctl_f16c, org_sysctl_f16c);
}
