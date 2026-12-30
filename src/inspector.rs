/*
 * Follow the red pipe_buffer
 */
use std::{
    fs::File,
    io::{self, Error, ErrorKind, Read},
    os::unix::fs::FileExt,
};

use std::process;

fn get_symbol_addr(sym_name: &str) -> io::Result<u64> {
    let mut file = File::open("/proc/kallsyms")?;
    let mut buf = String::new();
    file.read_to_string(&mut buf)?;
    let mut value: u64 = 0;
    for line in buf.lines() {
        if line.contains(&sym_name) {
            let a = line.split(" ").next().expect("something went wrong");
            let retval: u64 = u64::from_str_radix(a, 16).unwrap(); // a.parse().expect("parse failed");
            // println!("{}",line);
            value = retval;
            break;
        }
    }
    if value != 0 {
        Ok(value)
    } else {
        Err(Error::new(
            ErrorKind::AddrNotAvailable,
            "kallysymsde bulunamadi",
        ))
    }
}

fn read_kcore_u64(vaddr: u64) -> io::Result<u64> {
    let file = File::open("/proc/kcore")?;

    // 64-bit ELF Header (64 byte)
    let mut ehdr = [0u8; 64];
    file.read_exact_at(&mut ehdr, 0)?;

    if &ehdr[0..4] != b"\x7fELF" {
        return Err(Error::new(ErrorKind::InvalidData, "Gecersiz ELF basligi"));
    }

    let e_phoff = u64::from_ne_bytes(ehdr[32..40].try_into().unwrap());
    let e_phentsize = u16::from_ne_bytes(ehdr[54..56].try_into().unwrap()) as usize;
    let e_phnum = u16::from_ne_bytes(ehdr[56..58].try_into().unwrap()) as usize;

    let mut phdrs = vec![0u8; e_phentsize * e_phnum];
    file.read_exact_at(&mut phdrs, e_phoff)?;

    const PT_LOAD: u32 = 1;

    for chunk in phdrs.chunks_exact(e_phentsize) {
        let p_type = u32::from_ne_bytes(chunk[0..4].try_into().unwrap());
        if p_type != PT_LOAD {
            continue;
        }

        let p_offset = u64::from_ne_bytes(chunk[8..16].try_into().unwrap());
        let p_vaddr = u64::from_ne_bytes(chunk[16..24].try_into().unwrap());
        let p_memsz = u64::from_ne_bytes(chunk[40..48].try_into().unwrap());

        if vaddr >= p_vaddr && vaddr.saturating_add(8) <= p_vaddr.saturating_add(p_memsz) {
            let file_offset = p_offset + (vaddr - p_vaddr);
            let mut val = [0u8; 8];
            file.read_exact_at(&mut val, file_offset)?;
            return Ok(u64::from_ne_bytes(val));
        }
    }

    Err(Error::new(
        ErrorKind::AddrNotAvailable,
        "Sanal adres PT_LOAD segmentlerinde bulunamadi",
    ))
}

pub struct KernelConfig {
    pub current_task: u64,
}

pub struct Offsets {
    pub next_task: u64,
    pub pid_offset: u64,
    pub task_struct_files: u64,
    pub fdt: u64,
    pub fd: u64,
    pub private_data: u64,
    pub pipe_buffer_offset: u64,
}

impl KernelConfig {
    pub fn new() -> KernelConfig {
        let current_task = 0;

        KernelConfig {
            current_task: current_task,
        }
    }

    pub fn find_current(&mut self, of: &Offsets, which: u32) {
        let pid;
        if which == 0 {
            pid = process::id();
        } else {
            pid = which;
        }
        let mut current = get_symbol_addr(" init_task").unwrap();
        loop {
            if read_kcore_u64(current + of.pid_offset).unwrap() as u32 == pid {
                break;
            }
            current = read_kcore_u64(current + of.next_task).unwrap() - of.next_task;
        }
        println!("current task : {:#x}", current);
        self.current_task = current;
    }

    pub fn check_f_op(&self, p: u64, of: &Offsets) -> io::Result<u64> {
        let pipe_buffer_pointer = read_kcore_u64(p + of.pipe_buffer_offset).unwrap();
        let anon_pipe_buf_ops = get_symbol_addr("anon_pipe_buf_ops").unwrap();
        let val = read_kcore_u64(pipe_buffer_pointer + 2 * 8).unwrap();
        // println!("val : {:#x}", val);
        if val == anon_pipe_buf_ops {
            println!("[+] Check passed !");
            Ok(pipe_buffer_pointer)
        } else {
            Err(Error::new(
                ErrorKind::AddrNotAvailable,
                "private_data is not an pipe_inode_info",
            ))
        }
        /*
        let f_op = read_kcore_u64(p + 8).unwrap();
        println!("file->f_op : {:#x}", f_op);
        let pipefifo_fops = get_symbol_addr("pipefifo_fops").unwrap();
        if f_op == pipefifo_fops {
            println!("match !");
        }
        */
    }
    /*
     * task struct
     * struct files_struct	*files;
     * struct fdtable __rcu *fdt;
     * struct file __rcu **fd;
     * void *private_data;
     */
    pub fn get_file_private(&self, which_fd: u64, of: &Offsets) -> u64 {
        read_kcore_u64(
            read_kcore_u64(
                read_kcore_u64(
                read_kcore_u64(
                    read_kcore_u64(self.current_task + of.task_struct_files).unwrap() + of.fdt,
                )
                .unwrap() // *fdt
                    + of.fd,
            )
            .unwrap() // fd[X]
                + which_fd * 8,
            )
            .unwrap()
                + of.private_data,
        )
        .unwrap()
    }

    pub fn dump_page(&self, slab_page: u64, size: usize, offset: usize) {
        let object_count = 4096 / size;
        let per_obj = size / 8;
        let my_obj_index = offset / size;
        println!("dumping slab page");
        for o in 0..object_count {
            for i in 0..per_obj {
                print!(
                    "{:#018x} ",
                    read_kcore_u64(slab_page + o as u64 * size as u64 + i as u64 * 8).unwrap()
                );
            }
            let line = format!("-> object {o}");
            if o == my_obj_index {
                println!("\x1b[31m{line} (your object)\x1b[0m");
            } else {
                println!("{line}");
            }
        }
    }
}
