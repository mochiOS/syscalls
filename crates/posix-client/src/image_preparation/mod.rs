//! Shared user-space loader orchestration. Handles and allocations stay in an
//! externally owned Preparation so callback-aware runtimes can track its lifetime.
//! Parsing, search, relocation, initial TLS and lifecycle metadata are common;
//! the backend supplies explicit access authority and resource mechanisms.
use crate as mochios_posix_client;
use crate::newlib_errno::*;
use crate::protocol as posix_protocol;
use core::{ffi::c_int, marker::PhantomData, ptr};
mod dependencies;
mod interpreter;
pub mod scoped;
pub mod replay;
pub mod resident;

const PAGE_SIZE: usize = 4096;

#[derive(Clone, Copy, Default)]
pub struct Environment<'a> {
    pub library_path: Option<&'a [u8]>,
    pub preload: Option<&'a [u8]>,
    pub audit: Option<&'a [u8]>,
}

/// Borrowed loader output. Authorization and image installation remain with
/// the caller; this module never grants execution rights or changes a process.
pub struct Prepared<'a> {
    pub image: u32,
    /// Exact original root snapshot, retained even when output is transformed.
    pub source: &'a [u8],
    /// Exact output bytes retained by the owner, for execution authorization.
    pub bytes: &'a [u8],
    pub executable: Option<crate::process_image::Executable>,
    pub lifecycle: &'a [u8],
    pub tls: &'a [u8],
    pub indirect: &'a [u8],
    pub loaded_objects: &'a [u8],
}

/// Only the read-only object and startup metadata survive preparation.
/// The digest covers the exact bytes published by the loader.
pub struct Launch<'a> {
    pub image: u32,
    pub digest: [u8; 32],
    pub unchanged: bool,
    pub process: crate::process_image::Process<'a>,
}

/// Selection metadata for an immutable input captured by this preparation.
/// A pathname identifies a search candidate, never authenticates its contents.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source<'a> {
    Root,
    Dependency { needed: &'a [u8], path: &'a [u8] },
    Interpreter { path: &'a [u8] },
}

/// Explicit resource access, independent of libc globals and broker policy.
/// Status values are positive newlib errno values, translated at this boundary.
/// Library opens use read-only, nonblocking access under the selected context.
///
/// # Safety
/// `allocate` returns null or fresh storage of at least the requested size,
/// aligned to 16 bytes. `deallocate` frees those allocations and accepts null.
/// Their implementation and lifetime must not depend on a backend instance.
/// `critical` must defer callbacks capable of abandoning Rust frames until
/// resource acquisition/publication or release finishes. Ordinary Rust-only
/// callers may invoke the closure directly. Each returned Handle is a fresh
/// owned reference, closed by `close`; readonly_image grants only READ/TRANSFER.
pub unsafe trait Backend {
    fn critical<T>(operation: impl FnOnce() -> T) -> T;
    fn allocate(length: usize) -> *mut u8;
    /// # Safety
    /// The pointer is null or a live allocation returned by Self::allocate.
    unsafe fn deallocate(pointer: *mut u8);
    /// As for allocate, but the owner tracks the exact capacity. Runtimes
    /// can therefore return large scratch mappings to the OS immediately.
    fn allocate_buffer(capacity: usize) -> *mut u8 {
        Self::allocate(capacity)
    }
    /// # Safety
    /// Pointer is null or came from allocate_buffer with this capacity.
    unsafe fn deallocate_buffer(pointer: *mut u8, _capacity: usize) {
        unsafe { Self::deallocate(pointer) }
    }
    /// Best-effort reclamation. The allocation must stay readable and valid
    /// for deallocation even when the backend replaces these bytes with zeroes.
    /// # Safety
    /// This exclusive range belongs to a live allocate_buffer allocation.
    unsafe fn discard_buffer(_start: *mut u8, _length: usize) {}
    fn close(handle: u32);
    /// Allocation hint for the next capture only. Reads, EOF probing and
    /// authentication always determine the actual contents and length.
    fn capture_length_hint(&self) -> Option<usize> {
        None
    }
    /// Handle-aware variant for readers of captured memory objects.
    fn capture_length_hint_for(&self, _image: u32) -> Option<usize> {
        self.capture_length_hint()
    }
    fn read_at(&self, image: u32, output: &mut [u8], offset: usize) -> Result<usize, c_int>;
    /// Replay may supply the next immutable dependency without manufacturing
    /// a file. This lookup must not consume the event. Only validate_captured
    /// can authenticate the selected bytes and advance the transcript.
    fn replay_dependency(&self, _path: &[u8]) -> Result<Option<&[u8]>, c_int> {
        Ok(None)
    }
    fn open_library(&self, path: &[u8]) -> Result<crate::ObjectHandleAttachment<u32>, c_int>;
    fn validate_library(&self, file: crate::ObjectHandleAttachment<u32>) -> Result<(), c_int>;
    /// Check the exact captured input before parsing or emitting an image.
    /// Replacement within the caller's existing security domain may accept
    /// its own input. A launcher granting a new identity/capabilities must
    /// bind every input to its approved package policy here; a later pathname
    /// read cannot authenticate these bytes. Errors abort preparation intact.
    fn validate_captured(&self, source: Source<'_>, bytes: &[u8]) -> Result<(), c_int>;
    /// Whether this DT_NEEDED name is already initialized in this process.
    /// The runtime must pin that exact initial namespace until process exit and
    /// supply its default exports through the resident scope's external lookup.
    /// This never authorizes new code or skips authentication of a new mapping.
    /// Backends without an initial namespace must retain the default `false`.
    fn resident_library(_name: &[u8]) -> bool { false }

    fn entropy(&self, output: &mut [u8]) -> Result<(), c_int>;
    fn create_image(&self, length: usize) -> Result<u32, c_int>;
    fn write_at(&self, image: u32, bytes: &[u8], offset: usize) -> Result<usize, c_int>;
    fn readonly_image(&self, image: u32) -> Result<u32, c_int>;
    /// Fresh READ|MAP reference for initial RAM mappings, with no write,
    /// resize, duplicate or transfer authority. The producer closes its writer.
    fn readonly_metadata(&self, _: u32) -> Result<u32, c_int> {
        Err(ENOSYS)
    }
}

const MAX_IMAGE: usize = mnu_abi::exec::MAX_CAPTURED_IMAGE_BYTES;

// Only append-only transcripts can leave unused capacity uninitialized.
// Capture and typed slots require fully initialized storage.
struct Buffer<B: Backend, const ZERO_TAIL: bool = true> {
    pointer: *mut u8,
    length: usize,
    capacity: usize,
    backend: PhantomData<fn() -> B>,
}
impl<B: Backend, const ZERO_TAIL: bool> Default for Buffer<B, ZERO_TAIL> {
    fn default() -> Self {
        Self {
            pointer: ptr::null_mut(),
            length: 0,
            capacity: 0,
            backend: PhantomData,
        }
    }
}
impl<B: Backend, const ZERO_TAIL: bool> Buffer<B, ZERO_TAIL> {
    fn bytes(&self) -> &[u8] {
        if self.length == 0 {
            &[]
        } else {
            unsafe { core::slice::from_raw_parts(self.pointer, self.length) }
        }
    }
    fn reserve(&mut self, required: usize) -> Result<(), c_int> {
        if required <= self.capacity {
            return Ok(());
        }
        if required > MAX_IMAGE {
            return Err(EFBIG);
        }
        let capacity = required
            .checked_next_power_of_two()
            .unwrap_or(MAX_IMAGE)
            .min(MAX_IMAGE);
        self.reserve_exact(capacity)
    }

    // Output sizes are known before emission. Keep geometric growth for
    // streaming inputs, but don't fault in unused capacity for a final image.
    fn reserve_exact(&mut self, capacity: usize) -> Result<(), c_int> {
        if capacity > MAX_IMAGE {
            return Err(EFBIG);
        }
        if capacity <= self.capacity {
            return Ok(());
        }
        B::critical(|| {
            let pointer = B::allocate_buffer(capacity);
            if pointer.is_null() {
                return Err(ENOMEM);
            }
            unsafe {
                if self.length != 0 {
                    ptr::copy_nonoverlapping(self.pointer, pointer, self.length);
                }
                if ZERO_TAIL {
                    ptr::write_bytes(pointer.add(self.length), 0, capacity - self.length);
                }
                B::deallocate_buffer(self.pointer, self.capacity);
            }
            self.pointer = pointer;
            self.capacity = capacity;
            Ok(())
        })
    }
}

impl<B: Backend> Buffer<B> {
    fn slots<T>(&mut self, count: usize) -> Result<*mut T, c_int> {
        let bytes = count.checked_mul(core::mem::size_of::<T>()).ok_or(ENOMEM)?;
        if core::mem::align_of::<T>() > 16 {
            return Err(EINVAL);
        }
        self.reserve(bytes)?;
        self.length = bytes;
        Ok(self.pointer.cast())
    }

    /// Keep replay input alive independently of the borrowed transcript.
    fn capture_snapshot(&mut self, source: &[u8], limit: usize) -> Result<(), c_int> {
        if source.len() > limit || source.len() > MAX_IMAGE {
            return Err(EFBIG);
        }
        if source.is_empty() || self.capacity != 0 {
            return Err(ENOEXEC);
        }
        B::critical(|| {
            let pointer = B::allocate_buffer(source.len());
            if pointer.is_null() {
                return Err(ENOMEM);
            }
            // SAFETY: fresh storage is disjoint from the transcript. Initialize
            // every byte before publishing the allocation to the node.
            unsafe { ptr::copy_nonoverlapping(source.as_ptr(), pointer, source.len()) };
            self.pointer = pointer;
            self.length = source.len();
            self.capacity = source.len();
            Ok(())
        })
    }

    /// Capture directly into retained storage, allowing large positioned reads
    /// without an extra scratch allocation across callback-capable I/O.
    fn capture(&mut self, backend: &B, image: u32, limit: usize) -> Result<(), c_int> {
        // Start a bounded, hinted read at offset zero. A one-byte probe here
        // would add a provider round trip and misalign every subsequent read.
        // Larger hints still need evidence of data before allocation.
        let mut hint = if self.capacity == 0 && limit != 0 {
            backend.capture_length_hint_for(image).filter(|&n| n != 0 && n <= limit)
        } else {
            None
        };
        if let Some(size) = hint.filter(|&n| n <= 4 * 1024 * 1024) {
            self.reserve_exact(size)?;
            hint = None;
        }
        loop {
            if self.length == self.capacity || self.length == limit {
                // Probe EOF before growing a full allocation. At the byte
                // budget this also distinguishes exact fit from excess input.
                let mut first = [0];
                if read_at(backend, image, &mut first, self.length)? == 0 {
                    return Ok(());
                }
                let length = self
                    .length
                    .checked_add(1)
                    .filter(|n| *n <= limit)
                    .ok_or(EFBIG)?;
                if let Some(size) = hint.take() {
                    self.reserve_exact(size)?;
                } else {
                    self.reserve(length.max(PAGE_SIZE.min(limit)))?;
                }
                // SAFETY: fresh zeroed retained capacity covers this byte.
                unsafe { self.pointer.add(self.length).write(first[0]) };
                self.length = length;
            }
            let length = (self.capacity - self.length)
                .min(mnu_abi::provider::MAX_SHARED_READ_LEN)
                .min(limit - self.length);
            if length == 0 {
                continue;
            }
            // SAFETY: reserve initializes the full allocation. Only the
            // returned prefix becomes source data after the blocking call.
            let output =
                unsafe { core::slice::from_raw_parts_mut(self.pointer.add(self.length), length) };
            let count = read_at(backend, image, output, self.length)?;
            if count == 0 {
                return Ok(());
            }
            self.length += count;
        }
    }
}
impl<B: Backend, const ZERO_TAIL: bool> Drop for Buffer<B, ZERO_TAIL> {
    fn drop(&mut self) {
        B::critical(|| unsafe { B::deallocate_buffer(self.pointer, self.capacity) });
    }
}

/// Buffers and native references belong to this owner before any blocking I/O.
/// Use a fresh owner for each image; failed preparations cannot be reused.
/// C runtimes must register it with their callback-abandonment resource chain.
pub struct Preparation<B: Backend> {
    source: Buffer<B>,
    output: Buffer<B>,
    dependencies: dependencies::Dependencies<B>,
    interpreter: interpreter::Interpreter<B>,
    handle: u32,
    executable: Option<crate::process_image::Executable>,
    lifecycle: Buffer<B>,
    tls: Buffer<B>,
    indirect: Buffer<B>,
    loaded_objects: Buffer<B>,
    original: bool,
    started: bool,
}
impl<B: Backend> Default for Preparation<B> {
    fn default() -> Self {
        Self {
            source: Buffer::default(),
            output: Buffer::default(),
            dependencies: dependencies::Dependencies::default(),
            interpreter: interpreter::Interpreter::default(),
            handle: 0,
            executable: None,
            lifecycle: Buffer::default(),
            tls: Buffer::default(),
            indirect: Buffer::default(),
            loaded_objects: Buffer::default(),
            original: false,
            started: false,
        }
    }
}
impl<B: Backend> Drop for Preparation<B> {
    fn drop(&mut self) {
        if self.handle != 0 {
            B::critical(|| B::close(self.handle));
        }
    }
}
fn read_at<B: Backend>(
    backend: &B,
    image: u32,
    output: &mut [u8],
    offset: usize,
) -> Result<usize, c_int> {
    backend.read_at(image, output, offset).and_then(|count| {
        if count <= output.len() {
            Ok(count)
        } else {
            Err(EIO)
        }
    })
}
pub fn needs_preparation<B: Backend>(backend: &B, image: u32) -> Result<bool, c_int> {
    needs_preparation_from(|output, offset| read_at(backend, image, output, offset))
}

pub fn needs_preparation_bytes(bytes: &[u8]) -> Result<bool, c_int> {
    needs_preparation_from(|output, offset| {
        let remaining = bytes.get(offset..).unwrap_or(&[]);
        let length = remaining.len().min(output.len());
        output[..length].copy_from_slice(&remaining[..length]);
        Ok(length)
    })
}

fn needs_preparation_from(
    mut read_at: impl FnMut(&mut [u8], usize) -> Result<usize, c_int>,
) -> Result<bool, c_int> {
    let mut header = [0u8; 64];
    let mut read = 0;
    while read < header.len() {
        let n = read_at(&mut header[read..], read)?;
        if n == 0 {
            break;
        }
        read += n;
    }
    if read != 64 || header[..7] != [0x7f, b'E', b'L', b'F', 2, 1, 1] {
        return Ok(false);
    }
    if header[16..18] == 3u16.to_le_bytes() {
        return Ok(true);
    }
    if header[16..18] != 2u16.to_le_bytes() {
        return Ok(false);
    }
    let offset = usize::try_from(u64::from_le_bytes(header[32..40].try_into().unwrap()))
        .map_err(|_| ENOEXEC)?;
    let stride = usize::from(u16::from_le_bytes(header[54..56].try_into().unwrap()));
    let count = usize::from(u16::from_le_bytes(header[56..58].try_into().unwrap()));
    if stride < 56
        || count == 0
        || offset
            .checked_add(count.checked_mul(stride).ok_or(ENOEXEC)?)
            .is_none_or(|end| end > MAX_IMAGE)
    {
        return Err(ENOEXEC);
    }
    for index in 0..count {
        let mut entry = [0; 56];
        let mut done = 0;
        while done < entry.len() {
            let amount = read_at(&mut entry[done..], offset + index * stride + done)?;
            if amount == 0 {
                return Err(ENOEXEC);
            }
            done += amount;
        }
        if matches!(
            u32::from_le_bytes(entry[..4].try_into().unwrap()),
            2 | 3 | 0x6474e552
        ) {
            return Ok(true);
        }
    }
    Ok(false)
}
/// Optional caller-owned storage for a final link. The allocator must not
/// publish the output while it is being prepared. None requests heap storage.
pub trait LinkTarget {
    fn allocate(&mut self, length: usize) -> Result<Option<&mut [u8]>, c_int>;
}

/// Only borrow the destination during this link. No pointer into caller-owned
/// storage survives in Preparation, including when relocation fails.
struct LinkBuffer<'p, 't, B: Backend> {
    heap: &'p mut Buffer<B>,
    target: Option<&'t mut dyn LinkTarget>,
    supplied: Option<&'t mut [u8]>,
}

impl<B: Backend> LinkBuffer<'_, '_, B> {
    fn reserve(&mut self, length: usize) -> Result<&mut [u8], c_int> {
        if length > MAX_IMAGE {
            return Err(EFBIG);
        }
        if let Some(target) = self.target.take() {
            self.supplied = target.allocate(length)?;
        }
        if let Some(bytes) = self.supplied.as_deref_mut() {
            if bytes.len() != length {
                return Err(EIO);
            }
            return Ok(bytes);
        }
        self.heap.reserve_exact(length)?;
        self.heap.length = length;
        // SAFETY: the initialized heap buffer is exclusive for the entire link.
        Ok(unsafe { core::slice::from_raw_parts_mut(self.heap.pointer, length) })
    }
}

impl<B: Backend> Preparation<B> {
    fn begin(&mut self) -> Result<(), c_int> {
        if self.started {
            return Err(EINVAL);
        }
        self.started = true;
        Ok(())
    }

    fn link<'t>(
        &mut self,
        backend: &B,
        transcript: Option<&[u8]>,
        environment: Environment<'_>,
        identity: mochios_posix_client::process_image::Identity,
        target: Option<&'t mut dyn LinkTarget>,
    ) -> Result<Option<&'t [u8]>, c_int> {
        let mut supplied = None;
        backend.validate_captured(Source::Root, self.source.bytes())?;
        // Classify only the captured bytes. A preliminary read of the mutable
        // source must not select a different loading or verification path.
        self.original = !needs_preparation_bytes(self.source.bytes())?;
        let length = if self.original {
            if self.source.length == 0 {
                return Err(ENOEXEC);
            }
            self.source.length
        } else if crate::elf_launch::interpreter(self.source.bytes())
            .map_err(|_| ENOEXEC)?
            .is_some()
        {
            self.executable = Some(self.interpreter.build(
                self.source.bytes(),
                &mut self.output,
                backend,
            )?);
            self.output.length
        } else {
            let candidate = mochios_posix_client::pie::Pie::parse_object(self.source.bytes())
                .map_err(|_| ENOEXEC)?;
            let mut dependent = false;
            candidate
                .dependencies(|_| {
                    dependent = true;
                    Ok(())
                })
                .map_err(|_| ENOEXEC)?;
            let runtime = candidate.has_lifecycle_runtime().map_err(|_| ENOEXEC)?;
            let mut destination = LinkBuffer { heap: &mut self.output, target, supplied: None };
            let length = if candidate.is_fixed()
                || dependent
                || candidate.has_relro().map_err(|_| ENOEXEC)?
                || candidate.requires_tls_scope().map_err(|_| ENOEXEC)?
                || candidate.requires_indirect_scope().map_err(|_| ENOEXEC)?
                || (runtime && candidate.validate_direct_scope_startup().is_err())
            {
                self.executable = Some(self.dependencies.build(
                    self.source.bytes(),
                    transcript,
                    &mut destination,
                    &mut self.lifecycle,
                    &mut self.tls,
                    &mut self.indirect,
                    &mut self.loaded_objects,
                    backend,
                    environment,
                    identity,
                    runtime,
                )?);
                destination.supplied.as_ref().map_or(destination.heap.length, |bytes| bytes.len())
            } else {
                let pie = mochios_posix_client::pie::Pie::parse(self.source.bytes())
                    .map_err(|_| ENOEXEC)?;
                let length = pie.output_length().map_err(|_| ENOEXEC)?;
                let output = destination.reserve(length)?;
                let mut entropy = [0u8; 8];
                backend.entropy(&mut entropy)?;
                let alignment = pie.alignment();
                let base = 0x2000_0000u64
                    .checked_add(alignment - 1)
                    .map(|base| base & !(alignment - 1))
                    .ok_or(ENOEXEC)?;
                let slots = (64 * 1024 * 1024 / alignment).max(1);
                let bias = base
                    .checked_add((u64::from_le_bytes(entropy) % slots) * alignment)
                    .ok_or(ENOEXEC)?;
                self.executable = Some(pie.executable(bias).map_err(|_| ENOEXEC)?);
                if pie.write(bias, output).map_err(|_| ENOEXEC)? != length {
                    return Err(EIO);
                }
                length
            };
            supplied = destination.supplied.map(|bytes| &*bytes);
            length
        };
        // Fixed/native and dependency-free PIE images need inspection data
        // too. The interpreter path owns a separate graph and is not inferred
        // from the root's headers here.
        if self.loaded_objects.length == 0
            && crate::elf_launch::interpreter(self.source.bytes()).map_err(|_| ENOEXEC)?.is_none()
        {
            if let Ok(image) = crate::pie::Pie::parse_object(self.source.bytes()) {
                let objects = [crate::pie::link_scope::Object {
                    name: b"", image: &image,
                    bias: self.executable.map(|image| image.load_bias).unwrap_or(0),
                }];
                let size = crate::loaded_objects::encoded_length(&objects, b"")?;
                self.loaded_objects.reserve(size)?;
                let metadata = unsafe { core::slice::from_raw_parts_mut(self.loaded_objects.pointer, size) };
                crate::loaded_objects::encode(&objects, b"", metadata)?;
                self.loaded_objects.length = size;
            }
        }
        debug_assert_eq!(length, supplied.unwrap_or_else(|| self.image_bytes()).len());
        // No reference to the link graph escapes. Release its captured
        // libraries before creating the image or blocking on authorization.
        B::critical(|| drop(core::mem::take(&mut self.dependencies)));
        Ok(supplied)
    }

    fn load_image(
        &mut self,
        backend: &B,
        image: u32,
        environment: Environment<'_>,
        identity: crate::process_image::Identity,
    ) -> Result<(), c_int> {
        self.begin()?;
        self.source.capture(backend, image, MAX_IMAGE)?;
        self.link(backend, None, environment, identity, None)?;
        Ok(())
    }

    fn publish(&mut self, backend: &B, consume: bool) -> Result<(), c_int> {
        let length = self.image_bytes().len();
        B::critical(|| {
            self.handle = backend.create_image(length)?;
            if self.handle == 0 {
                return Err(EIO);
            }
            Ok(())
        })?;
        let mut offset = 0;
        let mut discarded = 0;
        while offset < length {
            // This is our private image object, not an arbitrary source
            // Provider. The backend may still return a shorter write.
            let bytes = &self.image_bytes()
                [offset..length.min(offset + mnu_abi::provider::MAX_SHARED_READ_LEN)];
            let n = backend.write_at(self.handle, bytes, offset)?;
            if n == 0 || n > bytes.len() {
                return Err(EIO);
            }
            offset += n;
            // Short writes can end inside a page. Reclaim only complete
            // transferred blocks, and never discard a borrowed Prepared view.
            let block = mnu_abi::provider::MAX_SHARED_READ_LEN;
            if consume && offset - discarded >= block {
                let buffer = if self.original { &mut self.source } else { &mut self.output };
                // SAFETY: the write borrow ended, and the entire block is
                // within the initialized prefix. No further read needs it.
                unsafe { B::discard_buffer(buffer.pointer.add(discarded), block) };
                discarded += block;
            }
        }
        // Keep no writable/resize alias while requesting execution authority.
        B::critical(|| {
            let read = backend.readonly_image(self.handle)?;
            if read == 0 || read == self.handle {
                return Err(EIO);
            }
            B::close(self.handle);
            self.handle = read;
            Ok(())
        })
    }

    fn image_bytes(&self) -> &[u8] {
        if self.original {
            self.source.bytes()
        } else {
            self.output.bytes()
        }
    }

    /// Release transient byte buffers before the kernel needs memory for
    /// its own authenticated snapshot and the new process address space.
    pub fn prepare_launch(
        &mut self,
        backend: &B,
        image: u32,
        environment: Environment<'_>,
        identity: crate::process_image::Identity,
    ) -> Result<Launch<'_>, c_int> {
        use sha2::{Digest, Sha256};
        self.load_image(backend, image, environment, identity)?;
        let digest = Sha256::digest(self.image_bytes()).into();
        let unchanged = self.original || self.source.bytes() == self.output.bytes();
        if !self.original {
            B::critical(|| self.source = Buffer::default());
        }
        self.publish(backend, true)?;
        // Publish the empty owners before callbacks may abandon the
        // registered frame, including between Drop and field replacement.
        B::critical(|| {
            self.source = Buffer::default();
            self.output = Buffer::default();
        });
        Ok(Launch {
            image: self.handle,
            digest,
            unchanged,
            process: crate::process_image::Process {
                image: self.executable,
                identity,
                lifecycle: self.lifecycle.bytes(),
                tls: self.tls.bytes(),
                indirect: self.indirect.bytes(),
                loaded_objects: self.loaded_objects.bytes(),
            },
        })
    }

    pub fn prepare(
        &mut self,
        backend: &B,
        image: u32,
        environment: Environment<'_>,
        identity: crate::process_image::Identity,
    ) -> Result<Prepared<'_>, c_int> {
        self.load_image(backend, image, environment, identity)?;
        self.publish(backend, false)?;
        Ok(Prepared {
            image: self.handle,
            source: self.source.bytes(),
            bytes: self.image_bytes(),
            executable: self.executable,
            lifecycle: self.lifecycle.bytes(),
            tls: self.tls.bytes(),
            indirect: self.indirect.bytes(),
            loaded_objects: self.loaded_objects.bytes(),
        })
    }
}
