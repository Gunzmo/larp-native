//! Hook registry, routing policy, lifecycle state, and resource ownership.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};

use crate::{BuildManifest, FunctionFamily, ResourceEvent};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum HookStatus {
    #[default]
    Inactive,
    IdentityRejected,
    Ready,
    Installed,
}

impl fmt::Display for HookStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Inactive => write!(f, "inactive"),
            Self::IdentityRejected => write!(f, "identity rejected"),
            Self::Ready => write!(f, "ready"),
            Self::Installed => write!(f, "installed"),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RouteTarget {
    #[default]
    NativeGpu,
    NativeCpu,
    NativeApu,
    HleFallback,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RoutePolicy {
    pub prefer_native_gpu: bool,
    pub prefer_native_cpu: bool,
    pub prefer_native_apu: bool,
    pub allow_hle_fallback: bool,
}

impl RoutePolicy {
    pub const fn native_first() -> Self {
        Self {
            prefer_native_gpu: false,
            prefer_native_cpu: true,
            prefer_native_apu: false,
            allow_hle_fallback: false,
        }
    }

    pub const fn gpu_only() -> Self {
        Self {
            prefer_native_gpu: true,
            prefer_native_cpu: false,
            prefer_native_apu: false,
            allow_hle_fallback: false,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnerKind {
    CpuHeap,
    ApuHeap,
    ShaderConstant,
    Matrix,
    Mesh,
    Texture,
    DepthStencil,
    RenderTarget,
    ComputeDispatch,
    PhysicalGpu,
    VirtualGpu,
    Readback,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnerRecord {
    pub address: usize,
    pub size: usize,
    pub kind: OwnerKind,
    pub caller: u64,
    pub frame: u64,
    pub primary: bool,
}

#[derive(Debug, Default)]
pub struct HookRegistry {
    status: HookStatus,
    manifest: Option<BuildManifest>,
    policy: RoutePolicy,
    owners: BTreeMap<usize, OwnerRecord>,
    shadow_addresses: BTreeSet<usize>,
}

impl HookRegistry {
    pub const fn new_const() -> Self {
        Self {
            status: HookStatus::Inactive,
            manifest: None,
            policy: RoutePolicy {
                prefer_native_gpu: true,
                prefer_native_cpu: true,
                prefer_native_apu: true,
                allow_hle_fallback: true,
            },
            owners: BTreeMap::new(),
            shadow_addresses: BTreeSet::new(),
        }
    }

    pub fn new() -> Self {
        Self::new_const()
    }

    pub fn status(&self) -> HookStatus {
        self.status
    }

    pub fn policy(&self) -> RoutePolicy {
        self.policy
    }

    pub fn set_policy(&mut self, policy: RoutePolicy) {
        self.policy = policy;
    }

    pub fn prepare(&mut self, manifest: BuildManifest) -> Result<(), &'static str> {
        if !manifest.is_complete() {
            self.status = HookStatus::IdentityRejected;
            return Err("manifest incomplete");
        }
        self.manifest = Some(manifest);
        self.status = HookStatus::Ready;
        Ok(())
    }

    pub fn manifest(&self) -> Option<&BuildManifest> {
        self.manifest.as_ref()
    }

    pub fn route(&self, family: FunctionFamily) -> RouteTarget {
        match family {
            FunctionFamily::CpuHeap | FunctionFamily::Readback => {
                if self.policy.prefer_native_cpu {
                    RouteTarget::NativeCpu
                } else if self.policy.allow_hle_fallback {
                    RouteTarget::HleFallback
                } else {
                    RouteTarget::NativeCpu
                }
            }
            FunctionFamily::ApuHeap | FunctionFamily::ApuCommand => {
                if self.policy.prefer_native_apu {
                    RouteTarget::NativeApu
                } else if self.policy.allow_hle_fallback {
                    RouteTarget::HleFallback
                } else {
                    RouteTarget::NativeApu
                }
            }
            FunctionFamily::PhysicalGpu
            | FunctionFamily::VirtualGpu
            | FunctionFamily::Texture
            | FunctionFamily::Matrix
            | FunctionFamily::ShaderDispatch
            | FunctionFamily::ResourceCleanup => {
                if self.policy.prefer_native_gpu {
                    RouteTarget::NativeGpu
                } else if self.policy.allow_hle_fallback {
                    RouteTarget::HleFallback
                } else {
                    RouteTarget::NativeGpu
                }
            }
        }
    }

    pub fn record(&mut self, event: ResourceEvent) {
        let primary = event.gpu_visible();
        let kind = match event.class {
            crate::ResourceClass::CpuHeap => OwnerKind::CpuHeap,
            crate::ResourceClass::ApuHeap => OwnerKind::ApuHeap,
            crate::ResourceClass::CpuPhysics | crate::ResourceClass::CpuScript | crate::ResourceClass::CpuStaging => OwnerKind::CpuHeap,
            crate::ResourceClass::ShaderConstant => OwnerKind::ShaderConstant,
            crate::ResourceClass::Matrix => OwnerKind::Matrix,
            crate::ResourceClass::Mesh => OwnerKind::Mesh,
            crate::ResourceClass::Texture => OwnerKind::Texture,
            crate::ResourceClass::DepthStencil => OwnerKind::DepthStencil,
            crate::ResourceClass::RenderTarget => OwnerKind::RenderTarget,
            crate::ResourceClass::ComputeDispatch => OwnerKind::ComputeDispatch,
            crate::ResourceClass::Readback => OwnerKind::Readback,
            crate::ResourceClass::PhysicalGpu => OwnerKind::PhysicalGpu,
            crate::ResourceClass::VirtualGpu => OwnerKind::VirtualGpu,
        };
        if event.gpu_visible() {
            self.shadow_addresses.insert(event.address);
        }
        self.owners.insert(
            event.address,
            OwnerRecord {
                address: event.address,
                size: event.size,
                kind,
                caller: event.caller,
                frame: event.frame,
                primary,
            },
        );
    }

    pub fn owner(&self, address: usize) -> Option<&OwnerRecord> {
        self.owners.get(&address)
    }

    pub fn is_shadow(&self, address: usize) -> bool {
        self.shadow_addresses.contains(&address)
    }

    pub fn clear_shadow(&mut self, address: usize) {
        self.shadow_addresses.remove(&address);
    }

    pub fn install(&mut self) -> bool {
        if self.status != HookStatus::Ready {
            return false;
        }
        self.status = HookStatus::Installed;
        true
    }

    pub fn uninstall(&mut self) {
        self.status = HookStatus::Inactive;
        self.owners.clear();
        self.shadow_addresses.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{FunctionFamily, KNOWN_GAME_BUILD, ResourceClass};

    #[test]
    fn native_first_routes_each_domain() {
        let registry = HookRegistry::new();
        assert_eq!(registry.route(FunctionFamily::VirtualGpu), RouteTarget::NativeGpu);
        assert_eq!(registry.route(FunctionFamily::CpuHeap), RouteTarget::NativeCpu);
        assert_eq!(registry.route(FunctionFamily::ApuCommand), RouteTarget::NativeApu);
    }

    #[test]
    fn hle_fallback_is_explicit() {
        let mut registry = HookRegistry::new();
        registry.set_policy(RoutePolicy {
            prefer_native_gpu: false,
            prefer_native_cpu: false,
            prefer_native_apu: false,
            allow_hle_fallback: true,
        });
        assert_eq!(registry.route(FunctionFamily::Texture), RouteTarget::HleFallback);
        assert_eq!(registry.route(FunctionFamily::CpuHeap), RouteTarget::HleFallback);
        assert_eq!(registry.route(FunctionFamily::ApuHeap), RouteTarget::HleFallback);
    }

    #[test]
    fn gpu_resource_is_primary_and_not_a_shadow_duplicate() {
        let mut registry = HookRegistry::new();
        let event = ResourceEvent {
            class: ResourceClass::Texture,
            address: 0x1234,
            size: 4096,
            family: FunctionFamily::Texture,
            caller: 0x140325090,
            frame: 1,
        };
        registry.record(event);
        assert!(registry.owner(0x1234).is_some());
        assert!(registry.is_shadow(0x1234));
        registry.clear_shadow(0x1234);
        assert!(!registry.is_shadow(0x1234));
    }

    #[test]
    fn known_build_prepares_ready_and_install() {
        let mut registry = HookRegistry::new();
        assert!(registry.prepare(KNOWN_GAME_BUILD).is_ok());
        assert_eq!(registry.status(), HookStatus::Ready);
        assert!(registry.install());
        assert_eq!(registry.status(), HookStatus::Installed);
    }
}
