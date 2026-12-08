#include "SandboxUpdates.h"
#include "SandboxVersion.h"
#include "UpdateManifest.h"
#include "BuildInfo.h"
#include "GameSandbox.h"
#include "ProcessEnvironment.h"
#include <atomic>
#include <algorithm>
#include <future>
#include <cstring>
#include <limits>
#include <system_error>
#include <windows.h>
#include <winhttp.h>
#include <SDL3/SDL.h>
#include <chrono>
#include <fstream>
#include <stdexcept>
#include <vector>
namespace SandboxUpdates {
namespace {
std::wstring wide(const std::string& value) {
    if(value.empty())return {};
    int size=MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,value.data(),static_cast<int>(value.size()),nullptr,0);
    if(!size)throw std::runtime_error("Invalid UTF-8 update metadata.");
    std::wstring out(size,L'\0');MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,value.data(),static_cast<int>(value.size()),out.data(),size);return out;
}
std::wstring quote(const std::wstring& value) {
    std::wstring out=L"\"";size_t slashes=0;
    for(wchar_t c:value) {
        if(c==L'\\'){++slashes;continue;}
        if(c==L'\"'){out.append(slashes*2+1,L'\\');out+=c;}else{out.append(slashes,L'\\');out+=c;}
        slashes=0;
    }
    out.append(slashes*2,L'\\');return out+L'\"';
}
class Internet {
public:
    explicit Internet(HINTERNET handle=nullptr):handle_(handle){}
    ~Internet(){if(handle_)WinHttpCloseHandle(handle_);}
    operator HINTERNET()const{return handle_;}
private:HINTERNET handle_;
};
std::string fetchManifest(const std::string& url) {
    if(url.rfind("https://",0)!=0)throw std::runtime_error("Automatic update manifests require HTTPS.");
    const auto address=wide(url);URL_COMPONENTS components{};components.dwStructSize=sizeof(components);
    components.dwHostNameLength=components.dwUrlPathLength=components.dwExtraInfoLength=static_cast<DWORD>(-1);
    if(!WinHttpCrackUrl(address.c_str(),static_cast<DWORD>(address.size()),0,&components))throw std::runtime_error("Invalid update manifest URL.");
    const std::wstring host(components.lpszHostName,components.dwHostNameLength);
    std::wstring path(components.lpszUrlPath,components.dwUrlPathLength);
    if(components.dwExtraInfoLength)path.append(components.lpszExtraInfo,components.dwExtraInfoLength);
    if(path.empty())path=L"/";
    const auto agent=wide(std::string("DF-Sandbox/")+GameSandbox::version);
    Internet session(WinHttpOpen(agent.c_str(),WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,WINHTTP_NO_PROXY_NAME,WINHTTP_NO_PROXY_BYPASS,0));
    if(!session)throw std::runtime_error("Could not initialize the sandbox update connection.");
    WinHttpSetTimeouts(session,5000,5000,10000,10000);
    Internet connection(WinHttpConnect(session,host.c_str(),components.nPort,0));
    Internet request(WinHttpOpenRequest(connection,L"GET",path.c_str(),nullptr,WINHTTP_NO_REFERER,WINHTTP_DEFAULT_ACCEPT_TYPES,
        components.nScheme==INTERNET_SCHEME_HTTPS?WINHTTP_FLAG_SECURE:0));
    DWORD redirectPolicy=WINHTTP_OPTION_REDIRECT_POLICY_DISALLOW_HTTPS_TO_HTTP;
    if(!connection||!request||!WinHttpSetOption(request,WINHTTP_OPTION_REDIRECT_POLICY,&redirectPolicy,sizeof(redirectPolicy))||
       !WinHttpSendRequest(request,WINHTTP_NO_ADDITIONAL_HEADERS,0,WINHTTP_NO_REQUEST_DATA,0,0,0)||!WinHttpReceiveResponse(request,nullptr))
        throw std::runtime_error("Could not download the update manifest.");
    DWORD status=0,size=sizeof(status);
    if(!WinHttpQueryHeaders(request,WINHTTP_QUERY_STATUS_CODE|WINHTTP_QUERY_FLAG_NUMBER,WINHTTP_HEADER_NAME_BY_INDEX,&status,&size,WINHTTP_NO_HEADER_INDEX)||status!=200)
        throw std::runtime_error("The update server did not return a valid manifest.");
    std::string body;char buffer[8192];const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(30);
    for(;;) {
        DWORD count=0;if(!WinHttpReadData(request,buffer,sizeof(buffer),&count))throw std::runtime_error("The update connection was interrupted.");
        if(!count)break;
        if(body.size()+count>1024*1024||std::chrono::steady_clock::now()>deadline)throw std::runtime_error("The update manifest exceeds its size or time limit.");
        body.append(buffer,count);
    }
    return body;
}
std::filesystem::path executableRoot() {
    wchar_t path[32768];const auto count=GetModuleFileNameW(nullptr,path,32768);
    if(!count||count>=32768)throw std::runtime_error("Could not locate the sandbox executable.");
    return std::filesystem::path(path).parent_path();
}
}
void configureWindows(const std::filesystem::path& root){configureFile(root/L"assets/config.json",fetchManifest);}

namespace {
// The request and status channels are pre-opened by the trusted broker.
// They contain only a sequence number and display metadata. Neither can
// supply a URL, executable, path or command line to the broker.
struct StageWire { uint32_t generation=0; DFSandboxUpdateStatus status{}; };
constexpr wchar_t requestEnv[]=L"DF_SANDBOX_UPDATE_REQUEST";
constexpr wchar_t statusEnv[]=L"DF_SANDBOX_UPDATE_STATUS";
constexpr wchar_t installMutex[]=L"Local\\DFNewUpdateInstall";
uint32_t nextGeneration=0, visibleGeneration=0;
bool transfer(HANDLE file,void* data,DWORD size,bool write) {
    if(file==INVALID_HANDLE_VALUE)return false;
    LARGE_INTEGER zero{};DWORD count=0;
    if(!SetFilePointerEx(file,zero,nullptr,FILE_BEGIN))return false;
    return (write?WriteFile(file,data,size,&count,nullptr):ReadFile(file,data,size,&count,nullptr))&&count==size;
}
void copyText(char* out,size_t size,const std::string& value) {
    const auto n=std::min(size-1,value.size());std::memcpy(out,value.data(),n);out[n]='\0';
}
struct DownloadResult { std::filesystem::path directory,installer;std::string latest,error; };
struct BrokerSession {
    HANDLE request=INVALID_HANDLE_VALUE,status=INVALID_HANDLE_VALUE;
    std::filesystem::path requestPath,statusPath;
    std::wstring oldRequest,oldStatus;
    bool environmentSet=false;
    uint32_t generation=0;
    StageWire wire{};
    std::future<DownloadResult> pending;
    DownloadResult result;
    std::atomic<int> progress{0};
    std::atomic<bool> cancel{false};
};
BrokerSession& broker(){static BrokerSession value;return value;}
void writeStage(BrokerSession& b,uint32_t state,const std::string& detail,int percent) {
    b.wire.generation=b.generation;b.wire.status={};
    b.wire.status.struct_size=sizeof(DFSandboxUpdateStatus);b.wire.status.state=state;
    b.wire.status.progress_percent=static_cast<uint32_t>(std::clamp(percent,0,100));
    copyText(b.wire.status.detail,sizeof(b.wire.status.detail),detail);
    copyText(b.wire.status.latest_game,sizeof(b.wire.status.latest_game),b.result.latest);
    (void)transfer(b.status,&b.wire,sizeof(b.wire),true);
}
void removeStage(DownloadResult& result) {
    if(!result.directory.empty()){std::error_code ec;std::filesystem::remove(result.installer,ec);std::filesystem::remove(result.directory/L"ready",ec);std::filesystem::remove(result.directory,ec); }
    result={};
}
void downloadPackage(const std::string& url,const std::filesystem::path& path,
                     std::atomic<int>& progress,std::atomic<bool>& cancel) {
    if(url.rfind("https://",0)!=0)throw std::runtime_error("Automatic installation requires HTTPS.");
    auto address=wide(url);URL_COMPONENTS c{};c.dwStructSize=sizeof(c);
    c.dwHostNameLength=c.dwUrlPathLength=c.dwExtraInfoLength=static_cast<DWORD>(-1);
    if(!WinHttpCrackUrl(address.c_str(),static_cast<DWORD>(address.size()),0,&c)||c.nScheme!=INTERNET_SCHEME_HTTPS)
        throw std::runtime_error("Invalid update download URL.");
    std::wstring host(c.lpszHostName,c.dwHostNameLength),resource(c.lpszUrlPath,c.dwUrlPathLength);
    if(c.dwExtraInfoLength)resource.append(c.lpszExtraInfo,c.dwExtraInfoLength);
    if(resource.empty())resource=L"/";
    Internet session(WinHttpOpen(L"DF-Sandbox-Updater",WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,WINHTTP_NO_PROXY_NAME,WINHTTP_NO_PROXY_BYPASS,0));
    if(!session)throw std::runtime_error("Could not initialize update download.");
    WinHttpSetTimeouts(session,5000,10000,15000,15000);
    Internet connection(WinHttpConnect(session,host.c_str(),c.nPort,0));
    Internet request(WinHttpOpenRequest(connection,L"GET",resource.c_str(),nullptr,WINHTTP_NO_REFERER,WINHTTP_DEFAULT_ACCEPT_TYPES,WINHTTP_FLAG_SECURE));
    DWORD policy=WINHTTP_OPTION_REDIRECT_POLICY_DISALLOW_HTTPS_TO_HTTP;
    if(!connection||!request||!WinHttpSetOption(request,WINHTTP_OPTION_REDIRECT_POLICY,&policy,sizeof(policy))||
       !WinHttpSendRequest(request,WINHTTP_NO_ADDITIONAL_HEADERS,0,WINHTTP_NO_REQUEST_DATA,0,0,0)||!WinHttpReceiveResponse(request,nullptr))
        throw std::runtime_error("Could not connect to update download.");
    DWORD status=0,size=sizeof(status);
    if(!WinHttpQueryHeaders(request,WINHTTP_QUERY_STATUS_CODE|WINHTTP_QUERY_FLAG_NUMBER,WINHTTP_HEADER_NAME_BY_INDEX,&status,&size,WINHTTP_NO_HEADER_INDEX)||status!=200)
        throw std::runtime_error("The update server rejected the download.");
    constexpr uint64_t maximum=4ULL*1024*1024*1024;
    wchar_t length[32]{};size=sizeof(length);uint64_t total=0;
    if(WinHttpQueryHeaders(request,WINHTTP_QUERY_CONTENT_LENGTH,WINHTTP_HEADER_NAME_BY_INDEX,length,&size,WINHTTP_NO_HEADER_INDEX)){
        try{total=std::stoull(length);}catch(...){throw std::runtime_error("Invalid update size.");}
        if(total>maximum)throw std::runtime_error("Update package exceeds the size limit.");
    }
    std::ofstream out(path,std::ios::binary|std::ios::trunc);
    if(!out)throw std::runtime_error("Could not create the staged installer.");
    std::vector<char> buffer(128*1024);uint64_t received=0;
    const auto deadline=std::chrono::steady_clock::now()+std::chrono::minutes(30);
    while(true){
        if(cancel.load()||std::chrono::steady_clock::now()>deadline)throw std::runtime_error("Update download cancelled or timed out.");
        DWORD count=0;
        if(!WinHttpReadData(request,buffer.data(),static_cast<DWORD>(buffer.size()),&count))throw std::runtime_error("Update download interrupted.");
        if(!count)break;
        received+=count;if(received>maximum||(total&&received>total))throw std::runtime_error("Update package exceeds its expected size.");
        out.write(buffer.data(),count);if(!out)throw std::runtime_error("Could not write the staged installer.");
        if(total)progress.store(static_cast<int>(std::min<uint64_t>(99,received*100/total)));
    }
    out.flush();if(!out||!received||(total&&received!=total))throw std::runtime_error("Incomplete update package.");
    out.close();if(!out)throw std::runtime_error("Could not close the staged installer.");
    progress.store(100);
}
DownloadResult stagePackage(BrokerSession& b) {
    DownloadResult result;
    try {
        const auto root=executableRoot();configureWindows(root);
        if(!request(DF_UPDATE_CHECK))throw std::runtime_error("Update checking is not configured.");
        DFSandboxUpdateStatus status{};
        do{status=snapshot();if(status.state==DF_UPDATE_CHECKING)Sleep(10);}while(status.state==DF_UPDATE_CHECKING);
        if(b.cancel.load())throw std::runtime_error("Update cancelled.");
        if(status.state!=DF_UPDATE_AVAILABLE)throw std::runtime_error(status.detail[0]?status.detail:"No compatible update is available.");
        result.latest=status.latest_game;
        auto temp=std::filesystem::temp_directory_path();
        auto directory=temp/(L"df-stage-"+std::to_wstring(GetCurrentProcessId())+L"-"+std::to_wstring(GetTickCount64()));
        // Never reuse an existing directory, or use one writable by the game.
        if(!std::filesystem::create_directory(directory))throw std::runtime_error("Could not create a private update staging directory.");
        result.directory=directory;result.installer=directory/L"installer.exe";
        downloadPackage(downloadUrl(),result.installer,b.progress,b.cancel);
    }catch(const std::exception& e){result.error=e.what();}
    catch(...){result.error="Could not stage update.";}
    return result;
}
void completeStage(BrokerSession& b,bool wait) {
    if(!b.pending.valid())return;
    if(!wait&&b.pending.wait_for(std::chrono::milliseconds(0))!=std::future_status::ready)return;
    b.result=b.pending.get();
    if(b.result.error.empty()&&!b.result.installer.empty()){
        writeStage(b,DF_UPDATE_STAGED,"Downloaded. The update will install when you quit the game.",100);
    }else{
        const auto error=b.result.error.empty()?"Could not download update.":b.result.error;
        removeStage(b.result);writeStage(b,DF_UPDATE_STAGE_ERROR,error,0);
    }
}
bool launchStagedInstaller(const DownloadResult& result) {
    const auto root=executableRoot();
    std::filesystem::path updater;
    for(const auto& candidate:{root/L"df-updater.exe",root.parent_path()/L"df-updater.exe",root.parent_path().parent_path()/L"df-updater.exe"})
        if(std::filesystem::is_regular_file(candidate)){updater=candidate;break;}
    if(updater.empty())return false;
    const auto ready=result.directory/L"ready";
    std::wstring command=quote(updater.wstring())+L" --mode install-staged --app-dir "+quote(root.wstring())+
        L" --staged-installer "+quote(result.installer.wstring())+L" --ready-file "+quote(ready.wstring())+
        L" --wait-pid "+std::to_wstring(GetCurrentProcessId())+L" --latest-version "+quote(wide(result.latest))+
        L" --current-version "+quote(wide(PLATFORMER_CLIENT_VERSION))+L" --current-version-id "+quote(wide(PLATFORMER_CLIENT_VERSION_ID));
    STARTUPINFOW startup{};startup.cb=sizeof(startup);PROCESS_INFORMATION process{};
    std::vector<wchar_t> text(command.begin(),command.end());text.push_back(0);
    if(!CreateProcessW(updater.c_str(),text.data(),nullptr,nullptr,FALSE,CREATE_NO_WINDOW,nullptr,root.c_str(),&startup,&process))return false;
    CloseHandle(process.hThread);
    bool acknowledged=false;
    for(int i=0;i<200;++i){
        if(WaitForSingleObject(process.hProcess,25)==WAIT_OBJECT_0)break;
        if(std::filesystem::is_regular_file(ready)){acknowledged=true;break;}
    }
    if(!acknowledged){TerminateProcess(process.hProcess,1);WaitForSingleObject(process.hProcess,5000);}
    CloseHandle(process.hProcess);return acknowledged;
}
}
bool beginWindowsBrokerSession(const std::filesystem::path& saveRoot) {
    auto& b=broker();
    b.generation=0;b.progress.store(0);b.cancel.store(false);b.wire={};b.result={};
    const auto suffix=std::to_wstring(GetCurrentProcessId())+L"-"+std::to_wstring(GetTickCount64());
    b.requestPath=saveRoot/(L".update-request-"+suffix);b.statusPath=saveRoot/(L".update-status-"+suffix);
    constexpr DWORD share=FILE_SHARE_READ|FILE_SHARE_WRITE;
    b.request=CreateFileW(b.requestPath.c_str(),GENERIC_READ|GENERIC_WRITE,share,nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,nullptr);
    b.status=CreateFileW(b.statusPath.c_str(),GENERIC_READ|GENERIC_WRITE,share,nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,nullptr);
    if(b.request==INVALID_HANDLE_VALUE||b.status==INVALID_HANDLE_VALUE){finishWindowsBrokerSession(0);return false;}
    uint32_t zero=0;if(!transfer(b.request,&zero,sizeof(zero),true)){finishWindowsBrokerSession(0);return false;}
    writeStage(b,DF_UPDATE_READY,"",0);
    b.oldRequest=ProcessEnvironment::wide(requestEnv);b.oldStatus=ProcessEnvironment::wide(statusEnv);b.environmentSet=true;
    if(!SetEnvironmentVariableW(requestEnv,b.requestPath.c_str())||!SetEnvironmentVariableW(statusEnv,b.statusPath.c_str())){
        clearWindowsBrokerEnvironment();finishWindowsBrokerSession(0);return false;
    }
    return true;
}
void clearWindowsBrokerEnvironment(){
    auto& b=broker();if(!b.environmentSet)return;
    SetEnvironmentVariableW(requestEnv,b.oldRequest.empty()?nullptr:b.oldRequest.c_str());
    SetEnvironmentVariableW(statusEnv,b.oldStatus.empty()?nullptr:b.oldStatus.c_str());
    b.environmentSet=false;
}
bool requestWindowsStage(){
    const auto requestPath=ProcessEnvironment::wide(requestEnv),statusPath=ProcessEnvironment::wide(statusEnv);
    if(requestPath.empty()||statusPath.empty())return false;
    const auto status=CreateFileW(statusPath.c_str(),GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,nullptr);
    if(status==INVALID_HANDLE_VALUE)return false;CloseHandle(status);
    const auto file=CreateFileW(requestPath.c_str(),GENERIC_WRITE,FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,nullptr);
    if(file==INVALID_HANDLE_VALUE)return false;
    if(++nextGeneration==0)++nextGeneration;
    const bool ok=transfer(file,&nextGeneration,sizeof(nextGeneration),true);CloseHandle(file);
    if(ok)visibleGeneration=nextGeneration;return ok;
}
bool windowsStageSnapshot(DFSandboxUpdateStatus& status){
    if(!visibleGeneration)return false;
    const auto path=ProcessEnvironment::wide(statusEnv);
    const auto file=CreateFileW(path.c_str(),GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE,nullptr,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,nullptr);
    StageWire wire{};
    const bool ok=transfer(file,&wire,sizeof(wire),false);
    if(file!=INVALID_HANDLE_VALUE)CloseHandle(file);
    if(ok&&wire.generation==visibleGeneration&&wire.status.struct_size==sizeof(status)&&
       (wire.status.state==DF_UPDATE_DOWNLOADING||wire.status.state==DF_UPDATE_STAGED||wire.status.state==DF_UPDATE_STAGE_ERROR)){
        status=wire.status;status.detail[sizeof(status.detail)-1]='\0';status.latest_game[sizeof(status.latest_game)-1]='\0';
        status.progress_percent=std::min<uint32_t>(status.progress_percent,100);return true;
    }
    status={};status.struct_size=sizeof(status);status.state=DF_UPDATE_DOWNLOADING;
    copyText(status.detail,sizeof(status.detail),"Preparing background download...");
    return true;
}
void clearWindowsStageError(){
    DFSandboxUpdateStatus status{};
    if(windowsStageSnapshot(status)&&status.state==DF_UPDATE_STAGE_ERROR)visibleGeneration=0;
}
void pollWindowsBrokerSession(){
    auto& b=broker();if(b.request==INVALID_HANDLE_VALUE)return;
    completeStage(b,false);
    uint32_t generation=0;
    if(transfer(b.request,&generation,sizeof(generation),false)&&generation&&generation!=b.generation&&
       !b.pending.valid()&&b.result.installer.empty()){
        b.generation=generation;b.progress.store(0);b.cancel.store(false);b.result={};
        writeStage(b,DF_UPDATE_DOWNLOADING,"Preparing background download...",0);
        b.pending=std::async(std::launch::async,[&b]{return stagePackage(b);});
    }
    if(b.pending.valid())writeStage(b,DF_UPDATE_DOWNLOADING,"Downloading update in the background...",b.progress.load());
}
int finishWindowsBrokerSession(int gameExitCode){
    auto& b=broker();clearWindowsBrokerEnvironment();
    // Only the explicit update exit code may authorize installation. A crash
    // or ordinary restart never authorizes an installer to run.
    if(gameExitCode==GameSandbox::updateExitCode)pollWindowsBrokerSession();
    const bool active=b.pending.valid()||!b.result.installer.empty();
    if(gameExitCode!=GameSandbox::updateExitCode)b.cancel.store(true);
    completeStage(b,true);
    int result=gameExitCode;
    if(gameExitCode==GameSandbox::updateExitCode){
        bool handedOff=false;
        try{handedOff=!b.result.installer.empty()&&launchStagedInstaller(b.result);}catch(...){}
        if(handedOff){b.result={};result=0;}
        else{MessageBoxW(nullptr,L"The update could not be staged or started. Reopen the game to retry.",L"Sandbox updater",MB_OK|MB_ICONERROR);result=1;}
    }else if(active&&gameExitCode==75)result=0;
    removeStage(b.result);
    if(b.request!=INVALID_HANDLE_VALUE){CloseHandle(b.request);b.request=INVALID_HANDLE_VALUE;DeleteFileW(b.requestPath.c_str());}
    if(b.status!=INVALID_HANDLE_VALUE){CloseHandle(b.status);b.status=INVALID_HANDLE_VALUE;DeleteFileW(b.statusPath.c_str());}
    b.requestPath.clear();b.statusPath.clear();b.generation=0;
    return result;
}

bool handoff() {
    try {
        const auto root=executableRoot();configureWindows(root);
        if(!request(DF_UPDATE_CHECK))throw std::runtime_error("Update checking is not configured.");
        DFSandboxUpdateStatus status{};
        do{status=snapshot();if(status.state==DF_UPDATE_CHECKING)Sleep(10);}while(status.state==DF_UPDATE_CHECKING);
        if(status.state!=DF_UPDATE_AVAILABLE){
            if(status.state==DF_UPDATE_ERROR)throw std::runtime_error(status.detail);
            return false;
        }
        const auto url=downloadUrl();
        if(url.rfind("https://",0)!=0)throw std::runtime_error("Automatic installation requires an HTTPS download URL.");
        std::filesystem::path updater;
        for(const auto& candidate:{root/L"df-updater.exe",root.parent_path()/L"df-updater.exe",root.parent_path().parent_path()/L"df-updater.exe"})
            if(std::filesystem::is_regular_file(candidate)){updater=candidate;break;}
        if(updater.empty())throw std::runtime_error("df-updater.exe is missing from the installed game package.");
        std::wstring command=quote(updater.wstring())+L" --mode install --relaunch --app-dir "+quote(root.wstring());
        command+=L" --installer-url "+quote(wide(url));
        command+=L" --current-version "+quote(wide(PLATFORMER_CLIENT_VERSION));
        command+=L" --current-version-id "+quote(wide(PLATFORMER_CLIENT_VERSION_ID));
        command+=L" --latest-version "+quote(wide(status.latest_game));
        STARTUPINFOW startup{};startup.cb=sizeof(startup);PROCESS_INFORMATION process{};
        std::vector<wchar_t> text(command.begin(),command.end());text.push_back(0);
        if(!CreateProcessW(updater.c_str(),text.data(),nullptr,nullptr,FALSE,CREATE_NO_WINDOW,nullptr,root.c_str(),&startup,&process))
            throw std::runtime_error("The sandbox could not start the update installer helper.");
        CloseHandle(process.hThread);CloseHandle(process.hProcess);
        return true; // The broker exits, releasing its EXE before installation.
    }catch(const std::exception& error){MessageBoxA(nullptr,error.what(),"Sandbox updater",MB_OK|MB_ICONERROR);return false;}
}
}
