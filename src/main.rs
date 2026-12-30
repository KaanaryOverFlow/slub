use std::env;
mod inspector;

fn get_pid() -> u32 {
    let args: Vec<String> = env::args().collect();
    if let Some(arg) = args.get(1) {
        let value: u32 = arg.parse().expect("something went wrong !");
        value
    } else {
        0
    }
}

fn main() {
    let mut config = inspector::KernelConfig::new();
    let fd_to_trace = 3;
    let kmalloc_cache = 64;
    let pid = get_pid();
    let offset = inspector::Offsets {
        next_task: 1832,
        pid_offset: 2040,
        task_struct_files: 2656,
        fdt: 32,
        fd: 8,
        private_data: 24,
        pipe_buffer_offset: 208,
    };
    config.find_current(&offset, pid);
    let private_data = config.get_file_private(fd_to_trace, &offset);
    match config.check_f_op(private_data, &offset) {
        Ok(val) => {
            println!("slab page : {:#x}", val);
            config.dump_page(val & !0xfff, kmalloc_cache, val as usize & 0xfff);
        }
        _ => panic!("this is not a pipe_indoe_info"),
    }
}
