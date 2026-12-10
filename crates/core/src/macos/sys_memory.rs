use std::ffi::CStr;
use std::mem::{size_of, zeroed};
use std::ptr;

use crate::{CoreError, Result};

const _: () = assert!(size_of::<libc::vm_statistics64>() == 416);

extern "C" {
    static mach_task_self_: libc::mach_port_t;
    fn mach_host_self() -> libc::mach_port_t;
    fn host_page_size(
        host: libc::mach_port_t,
        out_page_size: *mut libc::vm_size_t,
    ) -> libc::kern_return_t;
    fn mach_port_deallocate(
        task: libc::mach_port_t,
        name: libc::mach_port_t,
    ) -> libc::kern_return_t;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryPressure {
    Normal,
    Warn,
    Critical,
    Unknown(u32),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SystemMemory {
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub wired_bytes: u64,
    pub compressed_bytes: u64,
    pub active_bytes: u64,
    pub inactive_bytes: u64,
    pub free_bytes: u64,
    pub swap_total_bytes: u64,
    pub swap_used_bytes: u64,
    pub pressure: MemoryPressure,
}

pub fn read_system_memory() -> Result<SystemMemory> {
    let total_bytes: u64 = sysctl_by_name(c"hw.memsize")?;
    let swap: libc::xsw_usage = sysctl_by_name(c"vm.swapusage")?;
    let pressure_raw: u32 = sysctl_by_name(c"kern.memorystatus_vm_pressure_level")?;

    let host = unsafe { mach_host_self() };
    let mut page_size_val: libc::vm_size_t = 0;
    let page_kr = unsafe { host_page_size(host, &mut page_size_val) };

    let mut vm: libc::vm_statistics64 = unsafe { zeroed() };
    let mut count = libc::HOST_VM_INFO64_COUNT;
    let vm_kr = unsafe {
        libc::host_statistics64(
            host,
            libc::HOST_VM_INFO64,
            (&mut vm as *mut libc::vm_statistics64) as libc::host_info64_t,
            &mut count,
        )
    };
    unsafe {
        mach_port_deallocate(mach_task_self_, host);
    }

    if page_kr != libc::KERN_SUCCESS {
        return Err(CoreError::Syscall {
            op: "host_page_size",
            detail: format!("kern_return={page_kr}"),
        });
    }
    if vm_kr != libc::KERN_SUCCESS {
        return Err(CoreError::Syscall {
            op: "host_statistics64",
            detail: format!("kern_return={vm_kr}"),
        });
    }

    let page_size = page_size_val as u64;
    let wired_bytes = (vm.wire_count as u64).saturating_mul(page_size);
    let compressed_bytes = (vm.compressor_page_count as u64).saturating_mul(page_size);
    let active_bytes = (vm.active_count as u64).saturating_mul(page_size);
    let inactive_bytes = (vm.inactive_count as u64).saturating_mul(page_size);
    let free_bytes = (vm.free_count as u64).saturating_mul(page_size);

    // Matches Activity Monitor: App Memory (internal - purgeable) + Wired + Compressed.
    let app_pages = (vm.internal_page_count as u64).saturating_sub(vm.purgeable_count as u64);
    let used_bytes = app_pages
        .saturating_mul(page_size)
        .saturating_add(wired_bytes)
        .saturating_add(compressed_bytes)
        .min(total_bytes);

    let pressure = match pressure_raw {
        1 => MemoryPressure::Normal,
        2 => MemoryPressure::Warn,
        4 => MemoryPressure::Critical,
        other => MemoryPressure::Unknown(other),
    };

    Ok(SystemMemory {
        total_bytes,
        used_bytes,
        wired_bytes,
        compressed_bytes,
        active_bytes,
        inactive_bytes,
        free_bytes,
        swap_total_bytes: swap.xsu_total,
        swap_used_bytes: swap.xsu_used,
        pressure,
    })
}

fn sysctl_by_name<T: Copy>(name: &CStr) -> Result<T> {
    let mut out: T = unsafe { zeroed() };
    let mut size = size_of::<T>();
    let rc = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            (&mut out as *mut T) as *mut libc::c_void,
            &mut size,
            ptr::null_mut(),
            0,
        )
    };
    if rc == -1 {
        return Err(CoreError::Io(std::io::Error::last_os_error()));
    }
    if size != size_of::<T>() {
        return Err(CoreError::Syscall {
            op: "sysctlbyname",
            detail: format!(
                "size mismatch for {}: expected {}, got {size}",
                name.to_string_lossy(),
                size_of::<T>()
            ),
        });
    }
    Ok(out)
}
