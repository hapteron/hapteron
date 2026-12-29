// One side of a stream, for bindings/interop.py. The programs of all languages do the same.
#include "hapteron.hpp"

#include <iostream>

using namespace hapteron;

static const int COUNT = 100;

static void say(const std::string &s) { std::cout << s << std::endl; }
static void say(const bytes &b) {
    static const char *digits = "0123456789abcdef";
    std::string s;
    for (auto x : b) (s += digits[x >> 4]) += digits[x & 15];
    say(s);
}
static bytes hear() {
    std::string s;
    std::getline(std::cin, s);
    bytes b;
    for (std::size_t i = 0; i + 1 < s.size(); i += 2) b.push_back(std::uint8_t(std::stoi(s.substr(i, 2), nullptr, 16)));
    return b;
}

static void write(place &place, std::uint8_t order, std::int32_t seal, std::uint32_t window) {
    answer a(place, hear());
    auto author = key::generate(HPT_ML_DSA_65);
    terms t;
    t.order = order, t.window = window, t.label = view("peer").copy(), t.until = place.time() + 600;
    source source(place, author, t, std::move(a));
    say(author.authority());
    say(source.frame());
    for (int i = 0; i < COUNT; i++) {
        if (source.room() == 0)
            for (auto &f : source.checkpoint(author)) say(f);
        std::string message = "message " + std::to_string(i);
        if (order == HPT_ANY && !seal) source.add(message);
        else say(source.data(message));
    }
    if (window)
        for (auto &f : source.checkpoint(author, true)) say(f);
    else say(source.end());
}

static void read(place &place, std::uint8_t order, std::int32_t seal, std::uint32_t window) {
    auto me = key::generate(HPT_ED25519);
    std::vector<hpt_offer> offers;
    if (seal) offers.push_back({seal, HPT_X_WING});
    invitation invitation(place, &me, 0, offers);
    say(invitation.frame());
    expect e;
    e.author = hear(), e.me = me.authority(), e.invitation = &invitation, e.window = window, e.keep = 10;
    reader reader(place, e, hear());
    int count = 0;
    bytes kept;
    for (bytes frame = hear(); !frame.empty(); frame = hear()) {
        bytes copy = frame;
        event e = reader.take(copy);
        if (e.kind == HPT_EVENT_CHECKPOINT) reader.settle();
        if (e.message.empty()) continue;
        if (e.message != "message " + std::to_string(e.position)) throw std::runtime_error("another message");
        count++;
        if (e.position == 17 && order == HPT_ANY) kept = frame;
    }
    say(std::to_string(count) + " messages, " + std::to_string(reader.proven()) + " proven, label " +
        std::string(view(reader.label()).text()));
    say(window ? reader.evidence(17, kept) : bytes());
}

static void check(place &place) {
    bytes author = hear(), evidence = hear();
    say("position " + std::to_string(place.check_evidence(author, "message 17", evidence).position));
}

int main(int count, char **arguments) {
    try {
        place place("peer");
        std::string what = arguments[1];
        auto number = [&](int i) { return i < count ? std::stol(arguments[i]) : 0; };
        auto order = std::uint8_t(number(2));
        auto seal = std::int32_t(number(3));
        auto window = std::uint32_t(number(4));
        if (what == "write") write(place, order, seal, window);
        else if (what == "read") read(place, order, seal, window);
        else check(place);
    } catch (const std::exception &e) {
        std::cerr << e.what() << std::endl;
        return 1;
    }
}
