// Compile independently with each implementation. Emit every canonical root in order.
#include "verifork/cow_hamt.hpp"
#include <array>
#include <barrier>
#include <iostream>
#include <map>
#include <stdexcept>
#include <thread>
#include <vector>

using namespace verifork;
using Model = std::map<std::string,KvValue>;
static void check(bool ok) { if (!ok) throw std::runtime_error("snapshot mismatch"); }

static void exercise() {
    std::vector<CowHamt> roots(1);
    std::vector<Model> models(1);
    std::vector<uint64_t> expected;
    auto save = [&](CowHamt tree, Model model) {
        check(tree.to_sorted_map() == model && tree.size() == model.size());
        roots.push_back(tree.fork());
        models.push_back(std::move(model));
    };
    // Rebuild the same content in reverse order. Do not hash the original
    // snapshots yet: all readers must reach the cold roots together.
    for (unsigned i=0; i<1536; ++i) {
        auto from = i%19 == 18 ? (i*37u)%roots.size() : roots.size()-1;
        auto tree = roots[from].fork();
        auto model = models[from];
        auto key = std::string("item\0",5)+std::to_string((i*13u)%59);
        if (i%9==0 && !model.empty()) key=model.begin()->first;
        if (i%9==0 || i%11==0) {
            bool removed=false;
            tree=tree.erase(key,&removed);
            check(removed == (model.erase(key)!=0));
        } else {
            KvValue v{std::string("payload\0",8)+std::to_string(i),i%4,i,1+i/9};
            tree=tree.put(key,v);
            model[key]=v;
        }
        save(tree,model);
        if (i%7==0) save(tree.fork(),model);
    }
    for (const auto &m : models) {
        CowHamt rebuilt;
        for (auto it=m.rbegin();it!=m.rend();++it) rebuilt=rebuilt.put(it->first,it->second);
        expected.push_back(rebuilt.state_hash());
    }
    constexpr size_t readers=8;
    std::barrier syncPoint(readers);
    std::array<std::thread,readers> threads;
    std::array<bool,readers> passed{};
    for (size_t t=0;t<readers;++t) threads[t]=std::thread([&,t] {
        bool ok=true;
        for (size_t i=0;i<roots.size();++i) {
            auto view=roots[i].fork();
            syncPoint.arrive_and_wait();
            const auto h=view.state_hash();
            ok = ok && h==expected[i] && h==roots[i].state_hash();
        }
        passed[t]=ok;
    });
    for (auto& t:threads) t.join();
    for (bool ok:passed) check(ok);
    for (size_t i=0;i<roots.size();++i) {
        check(roots[i].to_sorted_map()==models[i] && roots[i].state_hash()==expected[i]);
        std::cout << i << ' ' << expected[i] << '\n';
    }
    // Prime a root before each edit, catching mistaken inheritance by path copies.
    CowHamt t;
    KvValue v{"stable",0,1,1};
    for (unsigned i=0;i<256;++i) {
        auto old=t.fork();
        const auto prior=old.state_hash();
        if (i%4==0) ++v.epoch;
        if (i%4==1) ++v.version;
        if (i%4==2) v.taint^=1;
        t=i%4==3 ? old.erase("same") : old.put("same",v);
        check(old.state_hash()==prior && t.state_hash()!=prior);
        std::cout << roots.size()+i << ' ' << t.state_hash() << '\n';
    }
}
int main() { exercise(); }
