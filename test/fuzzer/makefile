FUZZERS := $(basename $(wildcard fuzz_*))
DATA_SIZE_LIMIT := 1816 # maxmimum amount of data received from recvfrom in sys_recv_dhcp_packet_raw()
MAX_TOTAL_TIME := 300
JOBS := 4 # number of fuzzers to run in parallel

run:
	mkdir -p corpus 
	for fuzzer in $(FUZZERS); do \
	    clang -g -O1 -fsanitize=fuzzer,signed-integer-overflow,address -fprofile-instr-generate -fcoverage-mapping $$fuzzer.c ../../src/*.c -I../../include -I../../include_priv \
		-lamxb -lamxc -lamxd -lamxm -lamxo -lamxp -lamxj -lsahtrace -ldhcpoptions -o output/$$fuzzer; \
		LLVM_PROFILE_FILE="output/$$fuzzer.profraw" output/$$fuzzer -max_len=$(DATA_SIZE_LIMIT) -max_total_time=$(MAX_TOTAL_TIME) -jobs=$(JOBS) corpus/ seeds/ || exit 1; \
		llvm-profdata-11 merge -sparse output/$$fuzzer.profraw -o output/$$fuzzer.profdata; \
	done

	llvm-profdata-11 merge -sparse output/*.profdata -o output/all.profdata
	
	llvm-cov-11 show output/fuzz_dhcp_packet -instr-profile=output/all.profdata -format=html > output/report.html
	llvm-cov-11 report output/fuzz_dhcp_packet -instr-profile=output/all.profdata | tee output/report.txt

clean:
	rm output/* *.log

.PHONY: run clean
