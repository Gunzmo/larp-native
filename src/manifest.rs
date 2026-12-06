//! Target build identity and IAT slot manifest.

use core::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FunctionFamily {
    CpuHeap,
    ApuHeap,
    ApuCommand,
    PhysicalGpu,
    VirtualGpu,
    Texture,
    Matrix,
    ShaderDispatch,
    Readback,
    ResourceCleanup,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IatSlot {
    pub module: &'static str,
    pub symbol: &'static str,
    pub iat_rva: u32,
    pub family: FunctionFamily,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuildManifest {
    pub image_name: &'static str,
    pub sha256: &'static str,
    pub image_base: u64,
    pub slots: &'static [IatSlot],
}

impl BuildManifest {
    pub const fn is_complete(&self) -> bool {
        !self.sha256.is_empty() && self.image_base != 0 && !self.slots.is_empty()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdentityError {
    ShaMismatch,
    ImageMismatch,
    ManifestIncomplete,
}

impl fmt::Display for IdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ShaMismatch => write!(f, "game.exe SHA-256 mismatch"),
            Self::ImageMismatch => write!(f, "image name mismatch"),
            Self::ManifestIncomplete => write!(f, "build manifest is incomplete"),
        }
    }
}

impl std::error::Error for IdentityError {}

pub const KNOWN_GAME_BUILD: BuildManifest = BuildManifest {
    image_name: "game.exe",
    sha256: "e95020b2fa4a721db3df59fdecf75621730ac559d8835252f6c3b658d5a08993",
    image_base: 0x140000000,
    slots: &[
        IatSlot { module: "xmem.dll", symbol: "XMemAlloc", iat_rva: 0x6793a00, family: FunctionFamily::CpuHeap },
        IatSlot { module: "xmem.dll", symbol: "XMemAllocDefault", iat_rva: 0x6793a08, family: FunctionFamily::CpuHeap },
        IatSlot { module: "xmem.dll", symbol: "XMemAllocatePhysicalPages", iat_rva: 0x6793a10, family: FunctionFamily::PhysicalGpu },
        IatSlot { module: "xmem.dll", symbol: "XMemFree", iat_rva: 0x6793a18, family: FunctionFamily::CpuHeap },
        IatSlot { module: "xmem.dll", symbol: "XMemFreeDefault", iat_rva: 0x6793a20, family: FunctionFamily::CpuHeap },
        IatSlot { module: "xmem.dll", symbol: "XMemFreePhysicalPages", iat_rva: 0x6793a28, family: FunctionFamily::PhysicalGpu },
        IatSlot { module: "xmem.dll", symbol: "XMemMapPhysicalPages", iat_rva: 0x6793a40, family: FunctionFamily::PhysicalGpu },
        IatSlot { module: "xmem.dll", symbol: "XMemMapPhysicalPagesScatter", iat_rva: 0x6793a48, family: FunctionFamily::PhysicalGpu },
        IatSlot { module: "xmem.dll", symbol: "XMemTransferMemory", iat_rva: 0x6793a50, family: FunctionFamily::CpuHeap },
        IatSlot { module: "xmem.dll", symbol: "XMemVirtualAlloc", iat_rva: 0x6793a58, family: FunctionFamily::VirtualGpu },
        IatSlot { module: "d3d12_xs.dll", symbol: "D3D12ConfigureVirtualMemoryX", iat_rva: 0x6793c08, family: FunctionFamily::VirtualGpu },
        IatSlot { module: "d3d12_xs.dll", symbol: "D3D12XboxCreateDevice", iat_rva: 0x6793c18, family: FunctionFamily::VirtualGpu },
        IatSlot { module: "acphal.dll", symbol: "ApuAlloc", iat_rva: 0x6794188, family: FunctionFamily::ApuHeap },
        IatSlot { module: "acphal.dll", symbol: "ApuCreateHeap", iat_rva: 0x6794190, family: FunctionFamily::ApuHeap },
        IatSlot { module: "acphal.dll", symbol: "ApuFree", iat_rva: 0x6794198, family: FunctionFamily::ApuHeap },
        IatSlot { module: "acphal.dll", symbol: "ApuIsVirtualAddressValid", iat_rva: 0x67941a0, family: FunctionFamily::ApuHeap },
        IatSlot { module: "acphal.dll", symbol: "ApuMapApuAddress", iat_rva: 0x67941a8, family: FunctionFamily::ApuHeap },
        IatSlot { module: "acphal.dll", symbol: "ApuMapVirtualAddress", iat_rva: 0x67941b0, family: FunctionFamily::ApuHeap },
        IatSlot { module: "xapu.dll", symbol: "XApuConnect", iat_rva: 0x6794140, family: FunctionFamily::ApuCommand },
        IatSlot { module: "xapu.dll", symbol: "XApuDequeueResult", iat_rva: 0x6794148, family: FunctionFamily::ApuCommand },
        IatSlot { module: "xapu.dll", symbol: "XApuDisconnect", iat_rva: 0x6794150, family: FunctionFamily::ApuCommand },
        IatSlot { module: "xapu.dll", symbol: "XApuEnqueueCommand", iat_rva: 0x6794158, family: FunctionFamily::ApuCommand },
        IatSlot { module: "xapu.dll", symbol: "XApuGetResultCount", iat_rva: 0x6794160, family: FunctionFamily::ApuCommand },
    ],
};

pub const GPU_FUNCTIONS: &[(&str, u64, FunctionFamily)] = &[
    ("FUN_141e1cf60", 0x141e1cf60, FunctionFamily::VirtualGpu),
    ("FUN_141e6c110", 0x141e6c110, FunctionFamily::PhysicalGpu),
    ("FUN_141e86440", 0x141e86440, FunctionFamily::PhysicalGpu),
    ("FUN_142216940", 0x142216940, FunctionFamily::PhysicalGpu),
    ("FUN_1422163d0", 0x1422163d0, FunctionFamily::PhysicalGpu),
    ("FUN_14034beb0", 0x14034beb0, FunctionFamily::Texture),
    ("FUN_140325090", 0x140325090, FunctionFamily::Texture),
    ("FUN_14193de10", 0x14193de10, FunctionFamily::Texture),
    ("FUN_141d40f90", 0x141d40f90, FunctionFamily::Texture),
    ("FUN_142496b80", 0x142496b80, FunctionFamily::Texture),
    ("FUN_141d1d310", 0x141d1d310, FunctionFamily::Texture),
    ("FUN_1432860d0", 0x1432860d0, FunctionFamily::Texture),
    ("FUN_1457010f0", 0x1457010f0, FunctionFamily::ShaderDispatch),
    ("FUN_145af6ba0", 0x145af6ba0, FunctionFamily::Texture),
    ("FUN_1428ef700", 0x1428ef700, FunctionFamily::ShaderDispatch),
    ("FUN_1447c33c0", 0x1447c33c0, FunctionFamily::Matrix),
    ("FUN_1447c3b90", 0x1447c3b90, FunctionFamily::Matrix),
    ("FUN_1447c7450", 0x1447c7450, FunctionFamily::Matrix),
    ("FUN_14559f5a0", 0x14559f5a0, FunctionFamily::Matrix),
    ("FUN_1447d2980", 0x1447d2980, FunctionFamily::Matrix),
    ("FUN_1447d2e80", 0x1447d2e80, FunctionFamily::Matrix),
    ("FUN_1447f71a0", 0x1447f71a0, FunctionFamily::Matrix),
    ("FUN_140491ec0", 0x140491ec0, FunctionFamily::Matrix),
    ("FUN_14048ff70", 0x14048ff70, FunctionFamily::Matrix),
    ("FUN_141dc1fd0", 0x141dc1fd0, FunctionFamily::Matrix),
    ("FUN_142473090", 0x142473090, FunctionFamily::ResourceCleanup),
    ("FUN_14236ed60", 0x14236ed60, FunctionFamily::ResourceCleanup),
    ("FUN_1456ffe70", 0x1456ffe70, FunctionFamily::Texture),
    ("FUN_14374f390", 0x14374f390, FunctionFamily::Texture),
    ("FUN_1432b2880", 0x1432b2880, FunctionFamily::Texture),
    ("FUN_145c11310", 0x145c11310, FunctionFamily::Texture),
    ("FUN_14247af60", 0x14247af60, FunctionFamily::ShaderDispatch),
    ("FUN_145cdf040", 0x145cdf040, FunctionFamily::ShaderDispatch),
    ("FUN_141b1b710", 0x141b1b710, FunctionFamily::ShaderDispatch),
    ("FUN_141af3ba0", 0x141af3ba0, FunctionFamily::ShaderDispatch),
    ("FUN_141d73640", 0x141d73640, FunctionFamily::Texture),
    ("FUN_145972890", 0x145972890, FunctionFamily::Texture),
    ("FUN_145ba7e00", 0x145ba7e00, FunctionFamily::Texture),
    ("FUN_142a73330", 0x142a73330, FunctionFamily::Texture),
    ("FUN_14274c250", 0x14274c250, FunctionFamily::Texture),
    ("FUN_14274c8f0", 0x14274c8f0, FunctionFamily::Texture),
    ("FUN_14554cc50", 0x14554cc50, FunctionFamily::ResourceCleanup),
    ("FUN_140cc5160", 0x140cc5160, FunctionFamily::PhysicalGpu),
    ("FUN_145ba61f0", 0x145ba61f0, FunctionFamily::PhysicalGpu),
    ("FUN_145ba62d0", 0x145ba62d0, FunctionFamily::PhysicalGpu),
];
pub const CPU_APU_FUNCTIONS: &[(&str, u64, FunctionFamily)] = &[
    ("FUN_142474500", 0x142474500, FunctionFamily::CpuHeap),
    ("FUN_141d6bdf0", 0x141d6bdf0, FunctionFamily::CpuHeap),
    ("FUN_145b52510", 0x145b52510, FunctionFamily::CpuHeap),
    ("FUN_1443aec40", 0x1443aec40, FunctionFamily::ApuHeap),
    ("FUN_1443ae840", 0x1443ae840, FunctionFamily::ApuHeap),
    ("FUN_1443a6110", 0x1443a6110, FunctionFamily::ApuHeap),
    ("FUN_1443aee50", 0x1443aee50, FunctionFamily::ApuCommand),
    ("FUN_1443ae920", 0x1443ae920, FunctionFamily::ApuCommand),
    ("FUN_144eaa840", 0x144eaa840, FunctionFamily::ApuCommand),
    ("FUN_144eaa940", 0x144eaa940, FunctionFamily::ApuCommand),
    ("FUN_144ee9920", 0x144ee9920, FunctionFamily::ApuCommand),
    ("FUN_144f20900", 0x144f20900, FunctionFamily::ApuCommand),
    ("FUN_144f20ad0", 0x144f20ad0, FunctionFamily::ApuCommand),
    ("FUN_141f92cd0", 0x141f92cd0, FunctionFamily::CpuHeap),
    ("FUN_141c0a4c0", 0x141c0a4c0, FunctionFamily::CpuHeap),
    ("FUN_143a8dda0", 0x143a8dda0, FunctionFamily::CpuHeap),
    ("FUN_141d87ef0", 0x141d87ef0, FunctionFamily::CpuHeap),
    ("FUN_141d8c9b0", 0x141d8c9b0, FunctionFamily::CpuHeap),
    ("FUN_141af3ba0", 0x141af3ba0, FunctionFamily::CpuHeap),
    ("FUN_141dff060", 0x141dff060, FunctionFamily::CpuHeap),
    ("FUN_141e77c40", 0x141e77c40, FunctionFamily::ApuHeap),
    ("FUN_1457f5750", 0x1457f5750, FunctionFamily::CpuHeap),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DxrMethod {
    Constructor,
    Destructor,
    PrebuildInfo,
    BuildBatched,
    Copy,
    Rehydrate,
    Set64BitMortonCodes,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BvhImport {
    pub mangled: &'static str,
    pub iat_rva: u32,
    pub method: DxrMethod,
}

pub const XBOX_BVH_IMPORTS: &[BvhImport] = &[
    BvhImport { mangled: "??0XboxBvhBuilder@@QEAA@PEAUID3D12Device11@@_N@Z", iat_rva: 0x6793f78, method: DxrMethod::Constructor },
    BvhImport { mangled: "??1XboxBvhBuilder@@QEAA@XZ", iat_rva: 0x6793f80, method: DxrMethod::Destructor },
    BvhImport { mangled: "?BuildRaytracingAccelerationStructureBatched2X@XboxBvhBuilder@@QEAAXPEAUID3D12GraphicsCommandList6@@IPEBUD3D12XBOX_BUILD_RAYTRACING_ACCELERATION_STRUCTURE_BATCHED_DESC2@@@Z", iat_rva: 0x6793f88, method: DxrMethod::BuildBatched },
    BvhImport { mangled: "?CopyRaytracingAccelerationStructure@XboxBvhBuilder@@QEAAXPEAUID3D12GraphicsCommandList4@@_K1W4D3D12_RAYTRACING_ACCELERATION_STRUCTURE_COPY_MODE@@@Z", iat_rva: 0x6793f90, method: DxrMethod::Copy },
    BvhImport { mangled: "?GetRaytracingAccelerationStructurePrebuildInfo@XboxBvhBuilder@@QEAAXPEBUD3D12_BUILD_RAYTRACING_ACCELERATION_STRUCTURE_INPUTS@@PEBUD3D12XBOX_XDXR_STREAM_DESC@@PEAUD3D12_RAYTRACING_ACCELERATION_STRUCTURE_PREBUILD_INFO@@@Z", iat_rva: 0x6793f98, method: DxrMethod::PrebuildInfo },
    BvhImport { mangled: "?RehydrateRaytracingAccelerationStructureBatched2X@XboxBvhBuilder@@QEAAJPEAUID3D12_BUILD_RAYTRACING_ACCELERATION_STRUCTURE_DESC@@PEB_K@Z", iat_rva: 0x6793fa0, method: DxrMethod::Rehydrate },
    BvhImport { mangled: "?Set64BitMortonCodes@XboxBvhBuilder@@QEAAX_N@Z", iat_rva: 0x6793fa8, method: DxrMethod::Set64BitMortonCodes },
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_build_identity_is_complete() {
        assert_eq!(KNOWN_GAME_BUILD.image_name, "game.exe");
        assert!(KNOWN_GAME_BUILD.is_complete());
        assert_eq!(KNOWN_GAME_BUILD.slots.len(), 23);
    }

    #[test]
    fn gpu_and_cpu_seed_tables_are_separate() {
        assert!(GPU_FUNCTIONS.iter().any(|(name, _, _)| *name == "FUN_141d40f90"));
        assert!(CPU_APU_FUNCTIONS.iter().any(|(name, _, _)| *name == "FUN_1443aec40"));
    }

    #[test]
    fn xbox_bvh_import_table_is_exact() {
        assert_eq!(XBOX_BVH_IMPORTS.len(), 7);
        assert_eq!(XBOX_BVH_IMPORTS[0].iat_rva, 0x6793f78);
        assert_eq!(XBOX_BVH_IMPORTS[2].method, DxrMethod::BuildBatched);
        assert_eq!(XBOX_BVH_IMPORTS[3].method, DxrMethod::Copy);
        assert_eq!(XBOX_BVH_IMPORTS[4].method, DxrMethod::PrebuildInfo);
        assert_eq!(XBOX_BVH_IMPORTS[5].method, DxrMethod::Rehydrate);
        assert_eq!(XBOX_BVH_IMPORTS[6].iat_rva, 0x6793fa8);
    }
}
