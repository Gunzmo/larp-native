//! Allocation and data-flow resource classification.

use crate::FunctionFamily;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ResourceClass {
    CpuHeap,
    ApuHeap,
    CpuPhysics,
    CpuScript,
    CpuStaging,
    ShaderConstant,
    Mesh,
    Matrix,
    Texture,
    DepthStencil,
    RenderTarget,
    ComputeDispatch,
    Readback,
    PhysicalGpu,
    VirtualGpu,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ResourceCadence {
    LoadTime,
    PerFrame,
    Streaming,
    OnImpact,
    RayTracing,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResourceEvent {
    pub class: ResourceClass,
    pub address: usize,
    pub size: usize,
    pub family: FunctionFamily,
    pub caller: u64,
    pub frame: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PerFrameOwner {
    pub name: &'static str,
    pub address: u64,
    pub class: ResourceClass,
    pub cadence: ResourceCadence,
}

impl ResourceEvent {
    pub fn gpu_visible(&self) -> bool {
        matches!(
            self.class,
            ResourceClass::ShaderConstant
                | ResourceClass::Mesh
                | ResourceClass::Matrix
                | ResourceClass::Texture
                | ResourceClass::DepthStencil
                | ResourceClass::RenderTarget
                | ResourceClass::ComputeDispatch
                | ResourceClass::PhysicalGpu
                | ResourceClass::VirtualGpu
        )
    }

    pub fn cpu_visible(&self) -> bool {
        matches!(
            self.class,
            ResourceClass::CpuHeap
                | ResourceClass::ApuHeap
                | ResourceClass::CpuPhysics
                | ResourceClass::CpuScript
                | ResourceClass::CpuStaging
        )
    }
}

pub const PER_FRAME_OWNERS: &[PerFrameOwner] = &[
    PerFrameOwner { name: "FUN_140491ec0", address: 0x140491ec0, class: ResourceClass::Matrix, cadence: ResourceCadence::PerFrame },
    PerFrameOwner { name: "FUN_141dc1fd0", address: 0x141dc1fd0, class: ResourceClass::Matrix, cadence: ResourceCadence::PerFrame },
    PerFrameOwner { name: "FUN_141af3ba0", address: 0x141af3ba0, class: ResourceClass::ComputeDispatch, cadence: ResourceCadence::PerFrame },
    PerFrameOwner { name: "FUN_141d73640", address: 0x141d73640, class: ResourceClass::Texture, cadence: ResourceCadence::PerFrame },
    PerFrameOwner { name: "FUN_145972890", address: 0x145972890, class: ResourceClass::Texture, cadence: ResourceCadence::PerFrame },
    PerFrameOwner { name: "FUN_145ba7e00", address: 0x145ba7e00, class: ResourceClass::Texture, cadence: ResourceCadence::PerFrame },
    PerFrameOwner { name: "FUN_141b1b710", address: 0x141b1b710, class: ResourceClass::Texture, cadence: ResourceCadence::PerFrame },
    PerFrameOwner { name: "FUN_14274c250", address: 0x14274c250, class: ResourceClass::Texture, cadence: ResourceCadence::Streaming },
    PerFrameOwner { name: "FUN_14274c8f0", address: 0x14274c8f0, class: ResourceClass::Texture, cadence: ResourceCadence::Streaming },
    PerFrameOwner { name: "FUN_1457f5750", address: 0x1457f5750, class: ResourceClass::Texture, cadence: ResourceCadence::Streaming },
    PerFrameOwner { name: "FUN_145ba61f0", address: 0x145ba61f0, class: ResourceClass::PhysicalGpu, cadence: ResourceCadence::OnImpact },
    PerFrameOwner { name: "FUN_145ba62d0", address: 0x145ba62d0, class: ResourceClass::PhysicalGpu, cadence: ResourceCadence::OnImpact },
];
