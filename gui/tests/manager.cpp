#include "model.hpp"
#include "presentation.hpp"
#include "range_editor.hpp"
#include "event_publication.hpp"
#include "registry_fixture.hpp"
#include <shellapi.h>
#include <cassert>
#include <fstream>
#include <iostream>
#include <limits>
#include <tuple>

using namespace spg;
namespace {
void fails(const std::function<void()>& action) { bool failed=false; try { action(); } catch(const std::exception&) { failed=true; } assert(failed); }
struct Fixture {
    fs::path dir;
    Fixture() { GUID id{}; CoCreateGuid(&id); wchar_t token[40]; StringFromGUID2(id,token,40); dir=fs::temp_directory_path()/token; fs::create_directory(dir); }
    ~Fixture() { std::error_code ec; fs::remove_all(dir,ec); }
};
constexpr wchar_t context_classes[]=L"Software\\Classes\\";
constexpr const wchar_t* menu_classes[]={L"SunPack.FolderContextMenu",L"SunPack.BackgroundContextMenu",L"SunPack.FileContextMenu"};
constexpr const wchar_t* menu_parents[]={L"Directory\\shell\\SunPack",L"Directory\\Background\\shell\\SunPack",L"*\\shell\\SunPack"};
constexpr const wchar_t* menu_verbs[]={L"DirectExtract",L"PromptPassword",L"RecursiveExtract",L"WatchFolder",L"WatchFolderRecursive",L"UnwatchFolder"};

Json menu_commands() {
    Json commands=Json::object();
    for(size_t surface=0;surface<std::size(menu_classes);++surface) {
        auto root=std::wstring(context_classes)+menu_classes[surface]+L"\\shell\\";
        const auto parent=std::wstring(context_classes)+menu_parents[surface];
        assert(registry_string(parent,L"ExtendedSubCommandsKey")==menu_classes[surface]);
        for(size_t verb=0;verb<(surface==2?2:std::size(menu_verbs));++verb) {
            const auto path=root+menu_verbs[verb];
            commands[utf8(menu_classes[surface])][utf8(menu_verbs[verb])]={
                {"label",utf8(registry_string(path,L"MUIVerb"))},{"command",utf8(registry_string(path+L"\\command"))}};
        }
    }
    return commands;
}

void backups(Fixture& fixture) {
    const auto dir=fixture.dir/L"备份 测试",archive=dir/L"配置 和密码.zip";
    const auto config=dir/"sunpack_config.json",passwords=dir/"builtin_passwords.json";
    const std::string settings="{ \"cli\": {\"language\": \"ja\"} }\r\n";
    const std::string records=R"({"passwords":[{"value":" 合集 ","enabled":true}],"clipboard_history":["中文"],"recent_success_history":["abc"]})";
    for(auto selection:{BackupJob{archive,false,true,true},BackupJob{archive,false,true,false},BackupJob{archive,false,false,true}}) {
        atomic_write(config,settings);
        atomic_write(passwords,records);
        run_backup(dir,selection);
        atomic_write(config,"{}");
        atomic_write(passwords,"unchanged");
        auto restored=run_backup(dir,{archive,true});
        assert(read_file(config)==(selection.config?settings:"{}"));
        assert(read_file(passwords)==(selection.passwords?records:"unchanged"));
        assert(selection.config==!restored.config.fields.is_null() && selection.passwords==!restored.passwords.document.is_null());
    }
    atomic_write(passwords,"{}");
    run_backup(dir,{archive,false,true,true});
    atomic_write(config,settings);
    atomic_write(passwords,records);
    fails([&]{run_backup(dir,{archive,true});});
    assert(read_file(config)==settings && read_file(passwords)==records);
    atomic_write(config,R"({"filesystem":{"scan_filters":[{"name":"size_range","enabled":0}]}})");
    run_backup(dir,{archive,false,true,false});
    atomic_write(config,settings);
    fails([&]{run_backup(dir,{archive,true});});
    assert(read_file(config)==settings);
}

void native_context_menu_entrypoint(Fixture& fixture) {
    RegistryFixture registry;
    const auto app=fixture.dir/L"SunPack 中文 & (test)";
    const auto launcher=app/L"bin"/L"sunpack.exe";
    atomic_write(launcher,"");
    CliCommand cli{launcher,fixture.dir,{},app};
    using Action=ContextMenuAction;
    change_context_menu(cli,{Action::Refresh},"zh");
    assert(!(context_menu_state() & ContextMenuMaster));
    const auto full=change_context_menu(cli,{Action::Install},"zh");
    assert(context_menu_state() & ContextMenuMaster);
    const auto chinese=menu_commands();
    assert(chinese["SunPack.FolderContextMenu"]["DirectExtract"]["label"]=="解压该目录下文件");
    assert(chinese["SunPack.BackgroundContextMenu"]["RecursiveExtract"]["label"]=="递归解压目录下文件");
    assert(chinese["SunPack.FileContextMenu"]["PromptPassword"]["label"]=="输入密码解压该文件");
    change_context_menu(cli,{Action::Refresh},"en");
    const auto english=menu_commands();
    assert(english["SunPack.FolderContextMenu"]["DirectExtract"]["label"]=="Extract files in this folder");
    for(size_t surface=0;surface<std::size(menu_classes);++surface) {
        const auto name=utf8(menu_classes[surface]);
        for(const auto& [key, entry]:english[name].items()) {
            assert(entry["command"]==chinese[name][key]["command"]);
            auto line=wide(entry["command"].get<std::string>());
            auto token=surface==1?L"%V":L"%1";
            for(auto pos=line.find(token);pos!=std::wstring::npos;pos=line.find(token,pos))
                line.replace(pos,2,surface==2?L"D:\\file.bin":L"D:\\");
            int argc=0;
            auto argv=CommandLineToArgvW(line.c_str(),&argc);
            assert(argv);
            const std::vector<std::wstring> args(argv,argv+argc);
            LocalFree(argv);
            if(key.find("Watch")!=std::string::npos || key=="UnwatchFolder") {
                assert(args[6]==(key=="UnwatchFolder"?L"remove":L"add"));
                assert(resolve_path(args[7])==L"D:\\");
                assert(args.size()==(key=="WatchFolderRecursive"?9:8));
            } else if(surface==2) {
                const auto tail=key=="PromptPassword"?std::vector<std::wstring>{L"-a",L"-d",L"-pa"}
                    :std::vector<std::wstring>{L"-d",L"-pa"};
                assert(args[0]==launcher && args[1]==L"extract" && args[2]==L"D:\\file.bin");
                assert(std::vector<std::wstring>(args.begin()+3,args.end())==tail);
            } else {
                assert(args[0]==launcher && args[1]==L"extract" && resolve_path(args[2])==L"D:\\");
                assert(args[3]==L"-o" && resolve_path(args[4])==L"D:\\");
                assert(args.back()==L"-pa");
                const auto flag=key=="PromptPassword"?L"-a":L"-R";
                assert(key=="DirectExtract"?args.size()==6:args.size()==7 && args[5]==flag);
            }
        }
    }
    const auto scopes=context_menu_scopes("en");
    // An upgrade must rebind only the selected commands to the new launcher.
    const auto custom=change_context_menu(cli,{Action::Disable,scopes[2]["items"][3]["bit"]},"en");
    cli.executable=app/L"moved"/L"sunpack.exe";
    atomic_write(cli.executable,"");
    assert(change_context_menu(cli,{Action::Enable},"en")==custom);
    const auto background=std::wstring(context_classes)+menu_classes[1]+L"\\shell\\";
    assert(registry_missing(background+L"WatchFolder"));
    assert(registry_string(background+L"WatchFolderRecursive\\command").find(cli.executable.wstring())!=std::wstring::npos);
    change_context_menu(cli,{Action::Disable},{});
    change_context_menu(cli,{Action::Disable},{});
    assert(context_menu_state()==(custom & ~ContextMenuMaster));
    for(const auto& scope:scopes) for(const auto& item:scope["items"])
        change_context_menu(cli,{Action::Disable,item["bit"]},"en");
    assert(change_context_menu(cli,{Action::Enable},"en")==ContextMenuMaster);
    change_context_menu(cli,{Action::Refresh},"en");
    for(const auto* name:menu_classes) assert(registry_missing(std::wstring(context_classes)+name));
    for(const auto* name:menu_parents) assert(registry_missing(std::wstring(context_classes)+name));
    assert(change_context_menu(cli,{Action::Install},"en")==full);
    menu_commands();
}

void save_config_field(const fs::path& path,const std::string& pointer,const std::string& original,
    const std::string& type,const Json& value) {
    save_setting(path.parent_path(),{pointer,original,type,value});
}
Json event(const std::string& type,const fs::path& p,int ts) {
    return {{"event",type},{"path",utf8(p.wstring())},{"ts",ts}};
}
// These coarse scenarios cover independent contracts: projection/reset, coordinated edits,
// Windows identity/root policy. No benchmark assertions or implementation-mirroring tests.
void projection(Fixture& f) {
    auto p=f.dir/"events.json", source=f.dir/L"伪装.bin.001";
    std::array<std::vector<Json>,3> history;
    constexpr int records=420;
    for(int i=0;i<records;++i) {
        // Interleave the runs, with the oldest page entirely before the live window.
        auto run=i>=records/4 && i%2==0?2:i<records/2?0:1;
        history[run].push_back(event("done",f.dir/("carrier-"+std::to_string(i)+".001"),i+1));
    }
    publish_events(p,std::move(history[0]));
    publish_events(p,std::move(history[1]),read_json(p).at("runs"));
    publish_events(p,std::move(history[2]),read_json(p).at("runs"),true);
    EventLog log; log.set_path(p); assert(log.refresh()); assert(!log.refresh());
    const auto cold_name=log.manifest->runs[0].name;
    const auto cold_index=p.parent_path()/L"events.json.store"/(cold_name+".index");
    auto moved_index=cold_index; moved_index+=L".away";
    // An older run outside the newest page must not block that page's query.
    fs::rename(cold_index,moved_index);
    TaskFilter view; std::string cursor; int next=records-1; size_t pages=0;
    for(;;) {
        auto result=log.query({},view,"zh",cursor);
        if(!pages) fs::rename(moved_index,cold_index);
        assert(result["rows"].size()<=100);
        for(auto& row:result["rows"]) assert(row["name"]=="carrier-"+std::to_string(next--)+".001");
        ++pages;
        if(!result["hasMore"].get<bool>()) break;
        cursor=result["next"].get<std::string>();
        assert(log.has_cursor(cursor));
    }
    assert(next==-1 && pages==5);
    auto old_cursor=std::move(cursor);
    view.query="carrier-1.001";
    auto matched=log.query({},view);
    assert(matched["rows"].size()==1 && matched["rows"][0]["name"]==view.query);
    log.cancelled=[]{return true;}; view.query="not-present";
    assert(log.query({},view).is_null()); log.cancelled={};
    // A filtered page newer than the live run must not depend on its data.
    // A page that can contain the live row still needs to find it.
    publish_events(p,{event("done",f.dir/"deferred-carrier.001",2)},read_json(p).at("runs"),true);
    assert(log.refresh());
    const auto live_data=cold_index.parent_path()/(log.manifest->live->name+".data");
    auto moved_data=live_data; moved_data+=L".away";
    fs::rename(live_data,moved_data);
    view.query="carrier";
    assert(log.query({},view)["rows"].size()==100);
    fs::rename(moved_data,live_data);
    view.query="deferred-carrier.001";
    assert(log.query({},view)["rows"].at(0)["name"]==view.query);
    // A background rebuild can reuse the revision. Ordinary appends cannot
    // detect stale cards in that case; reuse this disk fixture at negligible cost.
    const auto before=log.manifest->revision;
    publish_events(p,{event("done",source,1)});
    auto replaced=read_json(p);
    replaced["task_revision"]=before;
    atomic_write(p,replaced.dump());
    assert(log.refresh() && !log.has_cursor(old_cursor));
    view.query.clear();
    assert(log.query({},view)["rows"][0]["name"]==utf8(source.filename().wstring()));
    // Live storage replacement has the same contract even when runs stay fixed.
    replaced["live"]=replaced["runs"][0]; replaced["runs"]=Json::array();
    atomic_write(p,replaced.dump()); assert(log.refresh());
    publish_events(p,{});
    auto empty=read_json(p); replaced["live"]=empty["runs"][0];
    atomic_write(p,replaced.dump()); assert(log.refresh());
    assert(log.query({},view)["rows"].empty());
    // A writer starting after the initial read used to produce an apparently
    // valid empty/partial page. Pre-read conflict tests cannot catch removal
    // of the final revision check; reuse this single-row disk fixture.
    publish_events(p,{event("failed_password",source,1)},Json::array(),true);
    assert(log.refresh());
    auto stable=log.query({},view);
    auto revision=log.manifest->revision;
    auto index=p.parent_path()/(p.filename().wstring()+L".store")/(log.manifest->live->name+".index");
    auto mark=[&](uint64_t value) { std::fstream file(index,std::ios::binary|std::ios::in|std::ios::out); file.write(reinterpret_cast<const char*>(&value),sizeof(value)); assert(file); };
    for(const auto& query:{"","not-present"}) {
        view.query=query;
        log.cancelled=[&]{mark(0); return false;};
        bool conflict=false;
        try { log.query({},view); }
        catch(const WinError& error) { conflict=error.code==ERROR_SHARING_VIOLATION; }
        assert(conflict);
        log.cancelled={}; mark(revision);
    }
    view.query.clear(); assert(log.query({},view)==stable);
    auto manifest=read_json(p);
    const auto live_count=manifest["live"]["count"];
    // An unchanged revision can still replace the bounds. An invalid
    // publication must leave the last complete snapshot available.
    manifest["live"]["count"]=manifest["live"]["head"];
    atomic_write(p,manifest.dump()); assert(!log.refresh() && log.query({},view)["rows"].empty());
    manifest["live"]["count"]=live_count;
    atomic_write(p,manifest.dump()); assert(!log.refresh() && log.query({},view)==stable);
    manifest["live"]["name"]="../invalid";
    atomic_write(p,manifest.dump()); fails([&]{log.refresh();}); assert(log.query({},view)==stable);
    fs::remove(p); fails([&]{log.refresh();}); assert(log.query({},view)==stable);
    // Numeric UTC epochs display in local wall time. TZ is process-only.
    auto publish=[&](const Json& value) { publish_events(p,{value}); assert(log.refresh()); };
    char* previous=nullptr; size_t count=0; _dupenv_s(&previous,&count,"TZ");
    std::string old_zone=previous?previous:""; std::free(previous);
    _putenv_s("TZ","UTC-8"); _tzset();
    publish(Json{{"event","done"},{"path",utf8(source.wstring())},{"ts",1792401342.731112}});
    auto time_row=log.query({},{}).at("rows").at(0);
    assert(time_row["time"]=="2026-10-19 17:15:42");
    TaskFilter time_view;time_view.query="2026-10-19 17:15";
    assert(log.query({},time_view)["rows"].size()==1);
    assert(!time_row.contains("details"));
    for(auto value:{Json(),Json("invalid")}) {
        publish(Json{{"event","done"},{"path",utf8(source.wstring())},{"ts",value}});
        assert(log.query({},{}).at("rows").at(0).at("time")=="");
        assert(log.query({},time_view)["rows"].empty());
    }
    publish(Json{{"event","done"},{"path",utf8(source.wstring())},{"ts",0}});
    assert(log.query({},{}).at("rows").at(0).at("time")=="1970-01-01 08:00:00");
    _putenv_s("TZ",old_zone.c_str()); _tzset();
    // Deduplication belongs to the successful GUI filter, but is visibly
    // distinct from extraction success and carries no invented output.
    publish(Json{{"event","watch_deduplicated"},{"path",utf8(source.wstring())},{"ts",1}});
    TaskFilter dedup_view; dedup_view.status="taskSucceeded";
    auto dedup_row=log.query({},dedup_view,"zh").at("rows").at(0);
    assert(dedup_row["statusTone"]=="success");
    assert(dedup_row["statusText"]=="去重跳过" && dedup_row["outputs"].empty());
    assert(log.query({},dedup_view,"en").at("rows").at(0).at("statusText")=="Duplicate skipped");
    dedup_view.status="taskFailed";
    assert(log.query({},dedup_view).at("rows").empty());


    // Password failures retain their existing title and supplied message when
    // projected from the unified public failure kind.
    publish(Json{{"event","failed_terminal"},{"path",utf8(source.wstring())},{"ts",1},
        {"error_kind","wrong_password"},{"error","密码未在密码表中"},
        {"failures",Json::array({Json{{"path","diagnostic"},{"event","done"},{"error","do not project"}}})}});
    auto password_row=log.query({},dedup_view,"zh").at("rows").at(0);
    assert(password_row["statusTone"]=="failure");
    assert(password_row["errorType"]=="密码错误" && password_row["error"]=="密码未在密码表中");
    assert(log.query({},dedup_view,"en").at("rows").at(0).at("errorType")=="Wrong password");

    // Resolve navigation from the same projected row at activation, including
    // deleted input archives and outputs moved after the page was displayed.
    auto monitor=f.dir/L"监控", nested=monitor/L"子目录", output=f.dir/L"输出";
    fs::create_directories(nested); fs::create_directory(output);
    auto file=nested/L"已删除的载体.001";
    auto sibling=f.dir/"Data2";
    WatchRoots roots={{f.dir},{monitor},{sibling}};
    auto file_text=utf8(file.wstring());
    auto grouped=Json{{"event","done"},{"path",file_text},{"ts",4},
        {"group",{{"path",file_text},{"members",{file_text}}}},
        {"output_dirs",{utf8((f.dir/L"missing").wstring()),utf8(output.wstring())}}};
    auto segment=event("done",sibling/"part.zip",3);
    segment["members"]={utf8((sibling/"part.z01").wstring())};
    segment["multipart"]=true;
    // Exercise component-prefix matching through the projected rows.
    publish_events(p,{grouped,segment,event("done",f.dir/"Data20"/"part.zip",2),
        event("done",f.dir.parent_path()/"untracked.zip",1)}); assert(log.refresh());
    auto rows=log.query(roots,{}).at("rows");
    auto row=rows.at(0);
    assert(row["root"]==utf8(monitor.wstring()));
    assert(rows.at(1)["root"]==utf8(sibling.wstring()));
    assert(rows.at(2)["root"]==utf8(f.dir.wstring()));
    assert(rows.at(3)["root"]=="@other");
    TaskFilter scoped;
    scoped.root=utf8(sibling.wstring());
    assert(rows.at(1)["parts"]==Json::array({"part.z01"}));
    scoped.query="DATA2/PART.z01";
    assert(log.query(roots,scoped).at("rows")==Json::array({rows.at(1)}));
    assert(row["directory"]==utf8(nested.wstring()) && row["parts"].empty());
    assert(task_directory(row)==output);
    fs::remove(output);
    assert(task_directory(row)==monitor);
    auto old_root=log.query({},{}).at("rows").at(0);
    assert(old_root["directory"]==row["directory"]);
    assert(task_directory(old_root)==nested);
    publish(Json{{"event","failed_password"},{"path",utf8(file.wstring())}});
    assert(task_directory(log.query(roots,{}).at("rows").at(0))==monitor);
    fs::remove(nested); fs::remove(monitor);
    fails([&]{task_directory(row);});
}
void editing(Fixture& f) {
    auto p=f.dir/"builtin_passwords.json";
    Json original={{"value","  #中文 密码  "},{"enabled",true},{"scopes",{"C:/A","D:/B"}}};
    atomic_write(p,Json({{"passwords",{original}},{"clipboard_history",{"后台密码"}},{"recent_success_history",Json::array()}}).dump());
    save_password(f.dir,{"","c:\\a",original,true,false,true});
    auto j=read_json(p); assert(j["passwords"][0]["scopes"]==Json::array({"D:/B"}));
    assert(j["clipboard_history"][0]=="后台密码");
    save_password(f.dir,{"","d:\\b",j["passwords"][0],true,false,true});
    assert(read_json(p)["passwords"].empty());
    save_password(f.dir,{" p # "}); assert(read_json(p)["passwords"][0]["value"]==" p # ");
    fails([&]{save_password(f.dir,{"wrong record","C:/A",original});});
    for(auto raw:{"{\"passwords\":[{\"value\":\"a\",\"scopes\":[]}],\"recent_success_history\":[]}","{\"passwords\":[],\"recent_success_history\":[],\"unknown\":1}","{\"passwords\":[{\"value\":\"a\",\"unknown\":1}],\"recent_success_history\":[]}","{\"passwords\":[],\"passwords\":[]}"})
        fails([&]{validate_passwords(parse_json(raw));});
    validate_passwords(parse_json(R"({"passwords":[{"value":"#","enabled":true,"scopes":["\\\\server\\share","C:/中文"]}],"clipboard_history":[],"recent_success_history":[]})"));
    // Coordinate with a second writer using the exact production lock.
    std::thread writer([&]{ FileMutex lock(p); auto current=read_json(p); current["clipboard_history"].push_back("latest"); atomic_write(p,current.dump()); }); writer.join();
    save_password(f.dir,{"after history"}); assert(read_json(p)["clipboard_history"].back()=="latest");
    auto before=read_file(p);
    fails([&]{save_password(f.dir,{std::string("valid\nbad\0",10),"",{},true,true});});
    assert(read_file(p)==before); // A bad record cannot commit a partial batch.
    save_password(f.dir,{" # batch \n # batch \nother","",{},true,true});
    assert(read_json(p)["passwords"].size()==4 && read_json(p)["clipboard_history"].back()=="latest");
    // Each exact scope keeps its own setting, including global and child scopes.
    Json scope_a={{"value","same"},{"enabled",true},{"scopes",{"C:/A"}}},scope_b={{"value","same"},{"enabled",true},{"scopes",{"D:/B"}}};
    Json document={{"passwords",{scope_a,scope_b}},{"clipboard_history",{"retained"}},{"recent_success_history",Json::array()}},retained,rebases;
    atomic_write(p,document.dump());
    auto apply=[&](const PasswordEdit& edit) {
        auto snapshot=save_password(f.dir,edit);
        document=std::move(snapshot.document);
        retained=std::move(snapshot.record);
        rebases=std::move(snapshot.rebases);
    };
    apply({"same","c:\\a\\child"});
    assert(retained["scopes"]==Json::array({"C:/A","c:\\a\\child","D:/B"}));
    auto combined=document["passwords"][0];
    apply({"","D:/B",combined,true,false,true});
    auto parent_and_child=scope_a;
    parent_and_child["scopes"].push_back("c:\\a\\child");
    assert(document["passwords"]==Json::array({parent_and_child}) && retained.is_null());
    const Json global={{"value","same"},{"enabled",true}};
    apply({"same"});
    assert(document["passwords"]==Json::array({parent_and_child,global}) && retained==global);
    apply({"same","D:/B"});
    assert(document["passwords"]==Json::array({combined,global}) && retained==combined);
    assert(rebases==Json::array({Json{{"originals",Json::array({parent_and_child})},{"record",combined}}}));
    apply({"same","D:/B",combined,false});
    auto disabled=scope_b;
    disabled["enabled"]=false;
    assert(document["passwords"]==Json::array({disabled,global,parent_and_child}) && retained==disabled);
    apply({"different","D:/B"});
    apply({"same","D:/B",document["passwords"].back()});
    assert(document["passwords"]==Json::array({disabled,global,parent_and_child}) && retained.is_null() && document["clipboard_history"][0]=="retained");
    Json earlier={{"value","earlier"},{"enabled",true}},existing={{"value","same"},{"enabled",true}};
    document["passwords"]=Json::array({earlier,existing});
    atomic_write(p,document.dump());
    apply({"same","",earlier});
    assert(document["passwords"]==Json::array({existing}) && retained.is_null());
    // A multi-scope legacy record is edited/deleted only in the selected
    // directory; other associations survive the same atomic transaction.
    Json multi={{"value","old"},{"enabled",true},{"scopes",{"C:/A","D:/B"}}};
    atomic_write(p,Json{{"passwords",{multi}},{"recent_success_history",Json::array()}}.dump());
    apply({"new\r\nextra\rnew\n\nextra","C:/A",multi,true,true});
    assert(retained==Json({{"value","new"},{"enabled",true},{"scopes",{"C:/A"}}}));
    assert(document["passwords"].size()==3 && document["passwords"][1]==Json({{"value","old"},{"enabled",true},{"scopes",{"D:/B"}}}));
    assert(document["passwords"][2]==Json({{"value","extra"},{"enabled",true},{"scopes",{"C:/A"}}}));
    const auto selected=document["passwords"][0];
    // A stale duplicate selection must not consume an unrelated scope.
    fails([&]{delete_passwords(f.dir,{"C:/A",{selected,selected}});});
    document=delete_passwords(f.dir,{"C:/A",{selected,document["passwords"][2]}}).document;
    assert(document["passwords"]==Json::array({Json{{"value","old"},{"enabled",true},{"scopes",{"D:/B"}}}}));
    save_password(f.dir,{"shared stored","C:/A"});
    save_password(f.dir,{"shared stored","D:/B"});
    save_password(f.dir,{"shared stored","c:\\a\\"});
    auto stored=read_json(p)["passwords"];
    assert(std::count_if(stored.begin(),stored.end(),[](const Json& row){return row["value"]=="shared stored";})==1);
    auto shared=std::find_if(stored.begin(),stored.end(),[](const Json& row){return row["value"]=="shared stored";});
    assert((*shared)["scopes"]==Json::array({"C:/A","D:/B"}));
    auto c=f.dir/"sunpack_config.json";
    auto source=std::string(R"({"filters":[{"name":"x","rules":["x]}","y\"[{",3]}], "recur\u0073ive_extract" : "*","unknown":{"label":"中文","large":9007199254740993,"huge":123456789012345678901234567890}})");
    atomic_write(c,source);
    save_config_field(c,"/recursive_extract","\"*\"","string","12");
    source.replace(source.find("\"*\""),3,"\"12\"");
    assert(read_file(c)==source);
    auto conf=read_json(c); assert(conf["unknown"]["large"].dump()=="9007199254740993");
    assert(read_file(c).find("123456789012345678901234567890")!=std::string::npos);
    auto fields=config_fields(conf,read_file(c));
    auto huge=std::find_if(fields.begin(),fields.end(),[](const Json& field){return field["id"]=="/unknown/huge";});
    assert((*huge)["text"]=="123456789012345678901234567890");
    assert(conf["filters"][0]["rules"]==Json::array({"x]}","y\"[{",3}));
    fails([&]{save_config_field(c,"/recursive_extract","\"*\"","string","13");});
    fails([&]{validate_setting("/runtime/process_mode",Json("typo"));});
    const auto flatten="/post_extract/flatten_directory_name";
    auto flatten_settings=describe_setting(flatten,"","zh");
    assert(flatten_settings["known"]==true && flatten_settings["options"].size()==2);
    atomic_write(c,R"({"post_extract":{"flatten_directory_name":"outer"}})");
    save_config_field(c,flatten,"\"outer\"","string","inner");
    assert(read_json(c)["post_extract"]["flatten_directory_name"]=="inner");
    fails([&]{save_config_field(c,flatten,"\"inner\"","string","unknown");});
    const std::string views="/filesystem/read_views";
    const auto methods=describe_setting(views,"","en")["options"];
    assert(methods.size()>1 && methods[0]["value"]=="plain");
    for(size_t index=1;index<methods.size();++index) {
        const auto name=methods[index]["value"].get<std::string>();
        validate_setting(views,Json::array({"plain",name+":+02"}));
        fails([&]{validate_setting(views,Json::array({name+":4294967296"}));});
    }
    fails([&]{validate_setting(views,Json::array({"unknown:1"}));});
    for(auto mode:{"none","file_id","hash"}) validate_setting("/watch/deduplication",Json(mode));
    fails([&]{validate_setting("/watch/deduplication",Json("sha256"));});
    for(auto scope:{"root","global"}) validate_setting("/watch/deduplication_scope",Json(scope));
    fails([&]{validate_setting("/watch/deduplication_scope",Json("volume"));});
    for(auto pointer:{"/watch/clipboard_builtin_max_entries","/passwords/recent_success_max_entries",
                      "/watch/event_log_retention_days","/watch/toast_report_retention_days"}) {
        validate_setting(pointer,Json(0));
        fails([&]{validate_setting(pointer,Json(-1));});
        for(auto language:{"zh","en","zh-TW","ja","ko"})
            assert(describe_setting(pointer,"",language)["description"].get<std::string>().find('0')!=std::string::npos);
    }
    for(auto bounds:{std::make_tuple("/performance/worker/space_poll_interval_ms",50,60000),
                     std::make_tuple("/performance/worker/space_status_report_interval_ms",1000,600000)}) {
        const auto& [pointer,lower,upper]=bounds;
        validate_setting(pointer,Json(lower)); validate_setting(pointer,Json(upper));
        fails([&]{validate_setting(pointer,Json(lower-1));});
        fails([&]{validate_setting(pointer,Json(upper+1));});
    }
    fails([&]{validate_setting("/embedded_scan/recursive_candidate_ratio",Json(1.5));});
    validate_setting("/recursive_extract",Json(12u));
    fails([&]{validate_setting("/recursive_extract",Json(12.0));});
    fails([&]{validate_setting("/recursive_extract",Json(-1));});
    fails([&]{validate_setting("/recursive_extract",Json("0"));});
    for(auto language:{"zh","en"}) {
        const std::string source=R"({"watch":{"custom":["keep"]}})";
        auto unknown=config_fields(parse_json(source),source,language);
        for(auto& field:unknown) assert(!field["known"].get<bool>() && field["editor"]=="readonly");
    }
}
// Existing file/edit tests only check rejection. This coarse scenario catches
// leaked message keys, frozen locales and lost Windows codes across the same
// exception/string boundary used by background saves, without extra processes.
void range_editing(Fixture& fixture) {
    Json sizeModule={{"name","size_range"},{"enabled",true},{"min_bytes",uint64_t(1)},{"max_bytes",Json()}};
    auto size=range_editor(sizeModule); size["lower"]="1.5"; size["lowerUnit"]=2;
    assert(range_configuration(size,false)["min_bytes"]==1572864);
    size["lower"]="9007199254740993"; size["lowerUnit"]=0;
    assert(range_configuration(size,false)["min_bytes"]==uint64_t(9007199254740993));
    size["lower"]="18446744073709551615.0";
    assert(range_configuration(size,false)["min_bytes"]==std::numeric_limits<uint64_t>::max());
    size["lowerUnit"]=1; fails([&]{range_configuration(size,false);});
    size["lower"]="-1"; fails([&]{range_configuration(size,false);});
    size["lower"]="1.1"; size["lowerUnit"]=1; size["upper"]="2.1"; size["upperUnit"]=1;
    auto rounded=range_configuration(size,false); assert(rounded["min_bytes"]==1127 && rounded["max_bytes"]==2150);
    size["lower"]="1";size["upper"]="1";size["lowerUnit"]=size["upperUnit"]=0;
    assert(range_configuration(size,false)["min_bytes"]==range_configuration(size,false)["max_bytes"]);
    size["lower"]="2"; fails([&]{range_configuration(size,false);});
    size["lower"]="";size["upper"]=""; assert(range_configuration(size,false)["min_bytes"].is_null());
    DYNAMIC_TIME_ZONE_INFORMATION east{}; east.Bias=-480; wcscpy_s(east.TimeZoneKeyName,L"China Standard Time");
    DYNAMIC_TIME_ZONE_INFORMATION utc{};wcscpy_s(utc.TimeZoneKeyName,L"UTC");
    Json timeModule={{"name","mtime_range"},{"enabled",true},{"start_utc","2024-01-01T20:30Z"},{"end_utc","2027-01-01T00:00Z"}};
    auto time=range_editor(timeModule,&east);
    assert(time["lower"]=="2024-01-02 04:30");
    assert(range_configuration(time,true,&utc)==timeModule); // Untouched UTC survives a timezone change.
    time["lower"]=time["upper"]="2024-02-29 12:34";
    const auto minute=range_configuration(time,true,&east);
    assert(minute["start_utc"]=="2024-02-29T04:34Z" && minute["end_utc"]==minute["start_utc"]);
    assert(range_configuration(range_editor(minute,&east),true,&east)==minute);
    time["lower"]="2023-02-29 00:00"; fails([&]{range_configuration(time,true,&east);});
    time["lower"]="2024-02-29 12:35"; fails([&]{range_configuration(time,true,&east);});
    DYNAMIC_TIME_ZONE_INFORMATION us{};wcscpy_s(us.TimeZoneKeyName,L"Eastern Standard Time"); us.Bias=300; us.DaylightBias=-60;
    us.DaylightDate.wMonth=3;us.DaylightDate.wDay=2;us.DaylightDate.wHour=2;
    us.StandardDate.wMonth=11;us.StandardDate.wDay=1;us.StandardDate.wHour=2;
    auto foldModule=timeModule;foldModule["start_utc"]="2024-11-03T05:30Z";
    auto fold=range_editor(foldModule,&us); assert(range_configuration(fold,true,&us)==foldModule);
    fold["lower"]="2024-03-10 02:30";fails([&]{range_configuration(fold,true,&us);});
    auto path=fixture.dir/"sunpack_config.json";
    std::string source="{\"filesystem\":{\"scan_filters\":["+sizeModule.dump()+","+timeModule.dump()+"]},\"unknown\":123456789012345678901234567890}";
    atomic_write(path,source); auto rows=config_fields(parse_json(source),source); assert(rows.size()==3);
    auto field=rows[0]; assert(field["type"]=="object" && field["range"]["lower"]=="1");
    auto replacement=range_configuration(size,false);
    save_config_field(path,field["id"],field["original"],"object",replacement);
    assert(read_json(path)["filesystem"]["scan_filters"][0]==replacement);
    fails([&]{save_config_field(path,field["id"],field["original"],"object",sizeModule);});
    fails([&]{save_config_field(path,field["id"].get<std::string>()+"/enabled","true","boolean",false);});
    assert(read_file(path).find("123456789012345678901234567890")!=std::string::npos);
    sizeModule["range"]="r > 0"; fails([&]{range_editor(sizeModule);});
}
void localization(Fixture& fixture) {
    auto rejected=[&](const std::function<void()>& action,const char* expected) {
        try { action(); assert(false); }
        catch(const std::exception& error) {
            assert(std::string(error.what())==expected);
            auto zh=translated_error(error,"zh"), en=translated_error(error,"en");
            assert(zh==tr(expected,"zh") && en==tr(expected,"en") && zh!=en && en!=expected);
        }
    };
    rejected([]{parse_json(R"({"a":1,"a":2})");},"jsonDuplicateKey");
    rejected([]{validate_passwords(Json::object());},"passwordArrayRequired");
    rejected([]{parse_roots("C:/input | out | maybe",{});},"deepDetectInvalid");
    try { parse_json("{invalid}"); assert(false); }
    catch(const std::exception& error) {
        assert(translated_error(error,"en").find("Invalid JSON near byte ")==0);
        assert(translated_error(error,"zh").find("JSON 格式无效")==0);
    }
    try { read_file(fixture.dir/"missing-file"); assert(false); }
    catch(const WinError& error) {
        assert(error.code==ERROR_FILE_NOT_FOUND);
        auto en=translated_error(error,"en"), zh=translated_error(error,"zh");
        assert(en.find("Read file failed (Windows error 2): ")==0 && en.find("opReadFile")==std::string::npos);
        assert(zh.find("读取文件失败（Windows 错误 2）")==0 && en!=zh);
        StartupFailure startup("stageLayout",Diagnostic::from(error));
        assert(translated_error(startup,"en").find("Startup failed (Load layout): Read file failed")==0);
    }
    Diagnostic literal{Diagnostic::Cli,"taskFailed {code}",7};
    auto cli=literal.display("en");
    assert(cli["source"]=="taskFailed {code}" && cli["text"]=="The command failed (exit code 7).\ntaskFailed {code}");
    auto data=fixture.dir/"locale"; fs::create_directory(data);
    assert(startup_language(data)=="en");
    struct LocaleCase { const char* input; const char* code; const char* title; const char* label; const char* menu; const wchar_t* locale; };
    for(const auto& test:std::initializer_list<LocaleCase>{
        {"zh","zh","SunPack 管理面板","简体中文","解压该目录下文件",L"zh-CN"},
        {"  ZH-tw  ","zh-TW","SunPack 管理介面","繁體中文","解壓縮此資料夾中的檔案",L"zh-TW"},
        {"JA","ja","SunPack マネージャー","日本語","このフォルダー内のファイルを展開",L"ja-JP"},
        {"ko","ko","SunPack 관리자","한국어","이 폴더의 파일 압축 풀기",L"ko-KR"},
        {"unsupported","en","SunPack Manager","English","Extract files in this folder",L"en-US"},
    }) {
        const Json canonical={{"cli",{{"language",test.input}}}};
        const auto source=canonical.dump();
        atomic_write(data/"sunpack_config.json",source);
        assert(startup_language(data)==test.code);
        const auto row=config_fields(canonical,source,test.code).at(0);
        const auto selected=row["options"].at(row["choice"].get<size_t>());
        assert(selected["value"]==test.code && selected["label"]==test.label);
        validate_setting("/cli/language",selected["value"]);
        const auto texts=interface_texts(test.code);
        assert(texts["title"]==test.title && !texts.contains("shellExtractFolder"));
        assert(tr("shellExtractFolder",test.code)==test.menu);
        assert(std::wstring_view(gui_text_locale(test.code))==test.locale);
    }
    fails([]{validate_setting("/cli/language",Json("unsupported"));});
    atomic_write(data/"sunpack_config.json","{"); assert(startup_language(data)=="en");
}
void roots(Fixture& f) {
    auto p=f.dir/"sunpack_watch_roots.txt";
    atomic_write(p,"# 保留注释\n"+utf8(f.dir.wstring())+" | relative | false | false | false | true\n"+utf8(f.dir.wstring())+" | 末条 | TRUE | false | false | true\n");
    auto roots=read_roots(p); assert(roots.size()==1 && roots[0].settings.deep && roots[0].settings.output=="末条");
    auto nested=f.dir/"Data"; fs::create_directory(nested);
    // A runtime-only fourth column must survive GUI edits of other settings;
    // changing the input path must make the replacement eligible for scanning.
    atomic_write(p,"# 保留注释\n"+utf8(f.dir.wstring())+" | 末条 | true | true | false | true\n");
    const RootDraft base{utf8(f.dir.wstring()),{"末条",true}}, child{utf8(nested.wstring()),{}};
    const RootDraft renamed{child.input,{"changed"}};
    save_roots(f.dir,{{base,base}});
    assert(read_roots(p)[0].initial_scanned);
    save_roots(f.dir,{{renamed,base}});
    assert(!read_roots(p)[0].initial_scanned);
    save_roots(f.dir,{{base,renamed},{child}});
    auto all=read_roots(p); assert(all.size()==2);
    auto duplicate_before=read_file(p);
    save_roots(f.dir,{{child}});
    assert(read_file(p)==duplicate_before);
    fails([&]{save_roots(f.dir,{{renamed}});});
    auto merged=save_roots(f.dir,{{base,child}});
    assert(merged.roots.size()==1 && merged.roots[0].settings==base.settings);
    assert(read_file(p).find("# 保留注释")!=std::string::npos);
    assert(path_key(L"C:/İ/中文/../A")==path_key(L"c:\\İ\\a"));
    assert(path_key(L"C:/Data/")==path_key(L"c:\\data"));
    assert(!is_under(path_key(L"C:/Data2/a"),path_key(L"C:/Data")));
    for(int i=0;i<501;++i) all.push_back({f.dir/std::to_wstring(i)});
    assert(directory_rows(all).size()==503);
}
void batch_editing(Fixture& fixture) {
    auto dir=fixture.dir/"batch"; fs::create_directory(dir);
    auto config=dir/"sunpack_config.json", passwords=dir/"builtin_passwords.json", roots=dir/"sunpack_watch_roots.txt";
    atomic_write(config,R"({"watch":{"toast_enabled":true,"clipboard_builtin_max_entries":1},"large":123456789012345678901234567890})");
    Json old={{"value","old"},{"enabled",true},{"scopes",{utf8(dir.wstring())}}};
    atomic_write(passwords,Json{{"passwords",{old}},{"clipboard_history",{"latest background history"}},{"recent_success_history",Json::array()}}.dump());
    atomic_write(roots,"# retained\n"+utf8(dir.wstring())+" | | false | false | false | true\n");
    const auto scope=utf8(dir.wstring());
    RootEdits root={RootEdit{{scope,{"new",true}},RootDraft{scope,{}}}};
    auto before_config=read_file(config), before_passwords=read_file(passwords), before_roots=read_file(roots);
    fails([&]{save_setting(dir,{"/watch/clipboard_builtin_max_entries","1","number","-1"});});
    assert(read_file(config)==before_config);
    assert(save_setting(dir,{"/watch/clipboard_builtin_max_entries","1","number","0"})=="0");
    assert(read_json(config)["watch"]["clipboard_builtin_max_entries"]==0);
    assert(save_setting(dir,{"/watch/toast_enabled","true","boolean",false})=="false");
    atomic_write(roots,utf8(dir.wstring())+" | external | false | false | false | true\n");
    try { save_roots(dir,root); assert(false); }
    catch(const std::runtime_error& error) { assert(std::string_view(error.what())=="rootConflict"); }
    atomic_write(roots,before_roots);
    save_roots(dir,root);
    // A changed file with an equal row count cannot serve as a delta base.
    auto changed=save_password(dir,{"changed",scope,old});
    auto snapshot=save_password(dir,{"fast-delta",scope,changed.record},before_passwords);
    assert(!snapshot.delta_base_matches);
    assert(snapshot.document==read_json(passwords) && snapshot.file_text==read_file(passwords));
    assert(snapshot.document["passwords"][0]["value"]=="fast-delta");
    assert(read_file(config).find("123456789012345678901234567890")!=std::string::npos);
    assert(read_json(config)["watch"]["toast_enabled"]==false);
    assert(read_json(passwords)["passwords"][0]["value"]=="fast-delta");
    assert(read_json(passwords)["clipboard_history"][0]=="latest background history");
    assert(read_roots(roots)[0].settings.deep && read_file(roots).find("# retained")!=std::string::npos);
    const auto& previous_record=snapshot.record;
    auto joined_scope=utf8((dir.parent_path()/L"joined-scope").wstring());
    auto joined=save_password(dir,{"fast-delta",joined_scope},snapshot.file_text);
    assert(joined.delta_base_matches);
    assert(joined.document["passwords"].size()==1 && joined.record["scopes"].size()==2);
    assert(joined.rebases.size()==1 && joined.rebases[0]["originals"]==Json::array({previous_record}) && joined.rebases[0]["record"]==joined.record);
    assert(password_matches_scope(joined.record,utf8(dir.wstring())) && password_matches_scope(joined.record,joined_scope));
    // Batch folder additions preflight together and ignore identical duplicates.
    auto first=dir/"first", second=dir/"second"; fs::create_directory(first); fs::create_directory(second);
    const auto add=[](const std::string& input) { return RootEdit{{input,{"",true}}}; };
    RootEdits batch={add("batch/first"),add("invalid|root")};
    auto before=read_file(roots);
    fails([&]{save_roots(dir,batch,dir.parent_path());});
    assert(read_file(roots)==before);
    batch[1]=add(utf8(second.wstring())); batch.push_back(add("batch/./FIRST"));
    auto added=save_roots(dir,batch,dir.parent_path());
    assert(added.roots.size()==3 && added.roots.back().settings.deep);
    assert(added.receipts.front().input==utf8(first.wstring()) && added.receipts.back().input==added.receipts.front().input);
    assert(added.file_text==read_file(roots));
    PasswordFilter view;
    auto saved=read_json(passwords);
    saved["passwords"].push_back({{"value","everywhere"},{"enabled",true}});
    auto global=password_rows(saved,view);
    assert(global["rows"].size()==1 && global["rows"][0]["value"]=="everywhere");
    view.scope=utf8(dir.wstring());
    auto matches=password_rows(saved,view); assert(matches["rows"].size()==1 && matches["rows"][0]["value"]=="fast-delta");
    view.scope=utf8((dir/"child").wstring()); assert(password_rows(saved,view)["rows"].empty());
    // GUI deletion removes exactly the deleted scope, preserving shared/global
    // entries, separately monitored children, similar prefixes and history.
    auto child=first/"child"; fs::create_directory(child);
    save_roots(dir,{{RootDraft{utf8(child.wstring()),{}}}});
    auto alias=first.wstring(); CharUpperBuffW(alias.data(),DWORD(alias.size())); alias+=L"/";
    Json cleanup={{"passwords",Json::array({
        Json{{"value","only"},{"enabled",true},{"scopes",{utf8(alias),utf8(first.wstring())}}},
        Json{{"value","shared"},{"enabled",true},{"scopes",{utf8(first.wstring()),utf8(second.wstring())}}},
        Json{{"value","global"},{"enabled",true}},Json{{"value","child"},{"enabled",true},{"scopes",{utf8(child.wstring())}}},
        Json{{"value","sibling-prefix"},{"enabled",true},{"scopes",{utf8((dir/"first2").wstring())}}}
    })},{"clipboard_history",{"only","background update"}},{"recent_success_history",Json::array()}};
    atomic_write(passwords,cleanup.dump());
    RootEdits deletion={RootEdit{{},RootDraft{utf8(first.wstring()),{}},true}};
    auto roots_before=read_file(roots), passwords_before=read_file(passwords);
    fails([&]{save_roots(dir,deletion);});
    assert(read_file(roots)==roots_before && read_file(passwords)==passwords_before);
    deletion[0].expected->settings.deep=true;
    auto readded=save_roots(dir,{deletion.front(),add("first")});
    assert(!readded.receipts[0].cleared_scope && readded.passwords.document.is_null());
    assert(read_file(passwords)==passwords_before);
    roots_before=read_file(roots);
    {
        Handle held(CreateFileW(roots.c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,0,nullptr));
        assert(held.value!=INVALID_HANDLE_VALUE);
        fails([&]{save_roots(dir,deletion);});
        assert(read_file(roots)==roots_before && read_file(passwords)==passwords_before);
    }
    auto cleaned=save_roots(dir,deletion);
    cleanup["passwords"].erase(cleanup["passwords"].begin());
    cleanup["passwords"][0]["scopes"]=Json::array({utf8(second.wstring())});
    assert(cleaned.receipts[0].cleared_scope && read_json(passwords)==cleanup && cleaned.passwords.document==cleanup && cleaned.passwords.rebases.size()==2);
    assert(read_roots(roots).size()==3 && fs::is_directory(first));
}
}
void password_history_refresh() {
    fails([]{parse_json(R"({"items":[{"value":1,"\u0076alue":2}]})");});
    PasswordHistorySpans spans;
    Json document;
    const std::string first=R"({"clipboard_history":["old"],"passwords":[{"value":"manual","enabled":true}],"recent_success_history":["first"]})";
    assert(spans.refresh({},first,"@all",document));
    assert(!document.contains("clipboard_history") && !document.contains("recent_success_history"));
    const auto* record=&document.at("passwords").at(0);
    spans.select(first,"@recent",document);
    auto copied=first;
    copied.replace(copied.find("\"old\""),5,"\"longer clipboard value\"");
    assert(!spans.refresh(first,copied,"@recent",document));
    assert(!document.contains("clipboard_history"));
    auto extracted=copied;
    extracted.replace(extracted.find("\"first\""),7,"\"second\"");
    assert(spans.refresh(copied,extracted,"@recent",document));
    assert(document.at("recent_success_history").at(0)=="second" && &document.at("passwords").at(0)==record);
    spans.select(extracted,"@history",document);
    assert(document.at("clipboard_history").at(0)=="longer clipboard value" && !document.contains("recent_success_history"));

    auto invalid=extracted;
    invalid.insert(invalid.find("\"second\"")+8,1,'\0');
    fails([&]{spans.refresh(extracted,invalid,"@recent",document);});
    for(const auto* entry:{R"("bad\u0000value")",R"(["nested"])","42","null","{}"}) {
        auto hidden=extracted;
        const std::string old="\"longer clipboard value\"";
        hidden.replace(hidden.find(old),old.size(),entry);
        fails([&]{spans.refresh(extracted,hidden,"@all",document);});
    }
    auto manual=extracted;
    manual.replace(manual.find("\"manual\""),8,"\"updated\"");
    assert(spans.refresh(extracted,manual,"@all",document));
    assert(document.at("passwords").at(0).at("value")=="updated");
}

int wmain(int argc,wchar_t** argv) {
    CoInitializeEx(nullptr,COINIT_MULTITHREADED);
    if(argc>=3 && std::wstring(argv[1])==L"--project") {
        try {
            EventLog log; log.set_path(argv[2]); log.refresh();
            TaskFilter view;
            if(argc>3) view.query=utf8(argv[3]);
            const auto cursor=argc>4?utf8(argv[4]):std::string{};
            WatchRoots roots;
            if(argc>5 && *argv[5]) { view.root=utf8(argv[5]); roots.push_back({fs::path(argv[5]),"",false}); }
            if(argc>6) view.status=utf8(argv[6]);
            std::cout<<Json{{"tasks",log.query(roots,view,"zh",cursor)}}.dump(); return 0;
        } catch(const WinError& error) { std::cerr<<error.what()<<"\n"; return int(error.code); }
    }
    if(argc==2 && std::wstring(argv[1])==L"--watch-status-follow") {
        assert(GetConsoleWindow()==nullptr);
        // Leading JSON whitespace makes this update cross the pipe read size.
        std::cout<<std::string(4096,' ')<<R"({"running":true,"enabled":true,"phase":"running"})"<<'\n';
        std::cout<<R"({"running":true,"enabled":false,"phase":"disabled"})"<<std::endl;
        Handle wait(CreateEventW(nullptr,TRUE,FALSE,nullptr));
        WaitForSingleObject(wait,INFINITE);
        return 0;
    }
    if(argc==3 && std::wstring(argv[1])==L"--mutex") { std::cout<<utf8(mutex_name(argv[2]))<<"\n"<<utf8(mutex_name(argv[2],L"SunPackWatchRoots"))<<"\n"; return 0; }
    if(argc>=2 && std::wstring(argv[1])==L"--echo") { Json args=Json::array(); for(int i=2;i<argc;++i) args.push_back(utf8(argv[i])); std::cout<<args.dump(); return 7; }
    if(argc==4 && std::wstring(argv[1])==L"--password-add") { save_password(fs::path(argv[2]).parent_path(),{utf8(argv[3])}); return 0; }
    if(argc==4 && std::wstring(argv[1])==L"--context-menu-commands") {
        RegistryFixture registry;
        change_context_menu({argv[2],{}, {},argv[3]},{ContextMenuAction::Enable},"en");
        std::cout<<menu_commands().dump(-1,' ',true);
        return 0;
    }
    try { Fixture f; native_context_menu_entrypoint(f); backups(f); projection(f); editing(f); password_history_refresh(); roots(f); range_editing(f); localization(f); batch_editing(f); std::cout<<"GUI file contracts passed\n"; }
    catch(const std::exception& e) { std::cerr<<e.what()<<"\n"; return 1; }
    CliCommand cli{executable_path(),fs::temp_directory_path(),{L"--echo"}};
    Handle stop(CreateEventW(nullptr,TRUE,FALSE,nullptr));
    auto output=run_cli(cli,{L"watch",L"enable",L"中文 空格",L"quote\"tail\\"},stop);
    assert(output.code==7 && parse_json(output.output)==Json::array({"watch","enable","中文 空格","quote\"tail\\"}));
    cli.prefix.clear();
    unsigned updates=0;
    follow_watch_status(cli,stop,[&](std::string_view line){
        const auto value=parse_json(line);
        assert(value["running"]==true);
        assert(value["enabled"]==(updates==0));
        if(++updates==2) SetEvent(stop);
    });
    assert(updates==2);
    CoUninitialize(); return 0;
}
