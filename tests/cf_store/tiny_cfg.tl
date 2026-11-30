// tests/cf_store/tiny_cfg.tl: cf/store_cfg.tl with tiny caches, for the
// DST's eviction runs (tests/cf_store/run.sh): every cache far smaller
// than the workload, so entries, rows and codes are evicted and read again
// all the time; the pinned (dirty) limits still hold a whole DST block.

const CS_ASETS = 2;
const CS_AWAY = 64;
const CS_AN = 128;
const CS_AB = 30720;             // CS_AN * 240
const CS_SSETS = 8;
const CS_SWAY = 64;
const CS_SN = 512;
const CS_SB = 65536;             // CS_SN * 128
const CS_NSETS = 4;
const CS_NWAY = 4;
const CS_NN = 16;
const CS_NB = 19840;             // CS_NN * 1240
const CS_CSETS = 1;
const CS_CWAY = 2;
const CS_CN = 2;
const CS_CHB = 64;
const CS_CBB = 65536;
const CS_JRB = 262144;
const CS_DA = 64;
const CS_DS = 256;
const CS_LLN = 768;
const CS_DFB = 1048576;          // the block diff's buffer
