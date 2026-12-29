////////////////////////////////////////////////////////////////////////////////
//                                                                            //
//  Copyright (C) 2024-2026, goatpig                                          //
//  Distributed under the MIT license                                         //
//  See LICENSE-MIT or https://opensource.org/licenses/MIT                    //
//                                                                            //
////////////////////////////////////////////////////////////////////////////////

#ifdef _WIN32
   #include <windows.h>
#else
   #include <sys/file.h>
   #include <sys/mman.h>
   #include <pwd.h>
#endif
#include <fcntl.h>
#include <unistd.h>
#include <string_view>
#include <cstring>
#include <cerrno>
#include <thread>

#include "FileUtils.h"
#include "log.h"

using namespace Armory;
using namespace Armory::FileUtils;

using namespace std::string_view_literals;

namespace {
   constexpr auto blkFilePrefix = "blk"sv;
   constexpr auto blkFileNumTemplace = "blk{:05}.dat"sv;
   //WalletManager looks for wallets in all files but the ones named "-lock"
   constexpr auto dirLockName = "bridge-lock"sv;
}

/////////////////////////////////////////////////////////////////////////////
// FileMap
FileMap::FileMap(const std::filesystem::path& path, bool write, size_t offset)
   : offset_(offset)
{
   int fd = 0;
   if (!pathExists(path, 2)) {
      //false positive warning, we often ask for block files that do not
      //exists as the way to check for exhaustion
      return;
   }

   try {
#ifdef _WIN32
      auto flag = _O_RDONLY | _O_BINARY;
      if (write) {
         flag = _O_RDWR | _O_BINARY;
      }

      fd = _wopen(path.c_str(), flag);
      if (fd == -1) {
         throw std::runtime_error("failed to open file");
      }

      auto size = _lseek(fd, 0, SEEK_END);
      if (size == 0) {
         throw std::runtime_error("empty file");
      }

      _lseek(fd, 0, SEEK_SET);
#else
      auto flag = O_RDONLY;
      if (write) {
         flag = O_RDWR;
      }
      fd = open(path.c_str(), flag);
      if (fd == -1) {
         throw std::runtime_error("failed to open");
      }

      auto size = lseek(fd, 0, SEEK_END);
      if (size == 0) {
         throw std::runtime_error("empty file");
      }

      lseek(fd, 0, SEEK_SET);
#endif
      size_ = size;
      if (offset_ > size_) {
         throw std::runtime_error("offset is too large");
      }

#ifdef _WIN32
      //create mmap
      auto fileHandle = (void*)_get_osfhandle(fd);
      uint32_t sizelo = size & 0xffffffff;
      uint32_t sizehi = size >> 16 >> 16;

      auto mmapflag = PAGE_READONLY;
      if (write) {
         mmapflag = PAGE_READWRITE;
      }
      auto mh = CreateFileMapping(fileHandle, NULL, mmapflag,
         sizehi, sizelo, NULL);
      if (!mh) {
         auto errorCode = GetLastError();
         std::stringstream errStr;
         errStr << errorCode << " (" << std::strerror(errorCode) << ")";
         throw std::runtime_error(errStr.str());
      }

      auto viewFlag = FILE_MAP_READ;
      if (write) {
         viewFlag = FILE_MAP_ALL_ACCESS;
      }
      ptr_ = (uint8_t*)MapViewOfFileEx(mh, viewFlag, 0, 0, size, NULL);
      if (ptr_ == nullptr) {
         auto errorCode = GetLastError();
         std::stringstream errStr;
         errStr << errorCode << " (" << std::strerror(errorCode) << ")";
         throw std::runtime_error(errStr.str());
      }

      CloseHandle(mh);
      _close(fd);
#else
      auto mapFlag = PROT_READ;
      if (write) {
         mapFlag |= PROT_WRITE;
      }
      ptr_ = (uint8_t*)mmap(0, size, mapFlag, MAP_SHARED, fd, 0);
      if (ptr_ == MAP_FAILED) {
         ptr_ = nullptr;
         std::stringstream errStr;
         errStr << errno << " (" << std::strerror(errno) << ")";
         throw std::runtime_error(errStr.str());
      }

      ::close(fd);
#endif
   } catch (const std::runtime_error &e) {
      if (fd != 0) {
#ifdef _WIN32
         _close(fd);
#else
         ::close(fd);
#endif
      }

      LOGERR << "FileMap error for path " << path.string() <<
         ", error: " << e.what();
   }
}

////
FileMap::~FileMap()
{
   close();
}

void FileMap::close()
{
   if (ptr_ != nullptr) {
#ifdef _WIN32
      if (!UnmapViewOfFile(ptr_)) {
         LOGERR << "failed to unmap file";
      }
#else
      if (munmap(ptr_, size_)) {
         LOGERR << "failed to unmap file";
      }
#endif
      ptr_ = nullptr;
   }
}

////
bool FileMap::sync() const
{
   //write the mapped pages back to the file
   if (ptr_ == nullptr) {
      return true;
   }
#ifdef _WIN32
   return FlushViewOfFile(ptr_, size_) != 0;
#else
   return msync(ptr_, size_, MS_SYNC) == 0;
#endif
}

////
bool FileMap::isValid() const
{
   return ptr_ != nullptr;
}

////
size_t FileMap::size() const
{
   return size_ - offset_;
}

////
uint8_t* FileMap::ptr() const
{
   return ptr_ + offset_;
}

/////////////////////////////////////////////////////////////////////////////
// FileCopy
FileCopy::FileCopy(const std::filesystem::path& path, size_t offset)
   : offset_(offset)
{
   int fd = 0;
   try {
#ifdef _WIN32
      auto flag = _O_RDONLY | _O_BINARY;
      fd = _wopen(path.c_str(), flag);
      if (fd == -1) {
         throw std::runtime_error("failed to open file");
      }

      size_t size = _lseek(fd, 0, SEEK_END);
      if (size == 0) {
         throw std::runtime_error("empty file");
      }
      _lseek(fd, offset, SEEK_SET);
#else
      auto flag = O_RDONLY;
      fd = open(path.c_str(), flag);
      if (fd == -1) {
         throw std::runtime_error("failed to open");
      }

      size_t size = lseek(fd, 0, SEEK_END);
      if (size == 0) {
         throw std::runtime_error("empty file");
      }
      lseek(fd, offset, SEEK_SET);
#endif
      if (offset >= size) {
         throw std::runtime_error("offset is too large");
      }
      size -= offset;

      //size the buffer to the next multiple of 8 so xorMe works on whole
      //8-byte chunks. The padding has to be within size(): ASan builds flag
      //any access past size(), even within capacity() (always on with libc++,
      //on with libstdc++ if built with _GLIBCXX_SANITIZE_VECTOR)
      data_.resize((size + 7) & ~7);
      size_ = size;

#ifdef _WIN32
      _read(fd, &data_[0], size);
      _close(fd);
#else
      read(fd, &data_[0], size);
      close(fd);
#endif
   } catch (const std::runtime_error &e) {
      if (fd != 0) {
#ifdef _WIN32
         _close(fd);
#else
         close(fd);
#endif
      }

      LOGERR << std::format(
         "FileCopy error for path: \"{}\" - error: {}",
         path.string(), e.what());
   }
}

void FileCopy::clear()
{
   data_.clear();
   size_ = 0;
}

////
bool FileCopy::isValid() const
{
   return !data_.empty();
}

////
size_t FileCopy::size() const
{
   return size_;
}

////
const uint8_t* FileCopy::ptr() const
{
   return data_.data();
}

void FileCopy::xorMe(uint64_t xorKey)
{
   if (data_.size() % 8 != 0) {
      throw std::length_error("xored block data is misaligned");
   }

   //the xor key is aligned to the start of the file, not the start of
   //this copy, so rotate it to match offset_
   unsigned shift = (offset_ % 8) * 8;
   if (shift != 0) {
      xorKey = (xorKey >> shift) | (xorKey << (64 - shift));
   }

   auto data64 = (uint64_t*)&data_[0];
   for (unsigned i = 0; i < data_.size() / 8; i++) {
      data64[i] ^= xorKey;
   }
}

/////////////////////////////////////////////////////////////////////////////
// DirLock
DirLock::DirLock(
   const std::filesystem::path& dir, std::chrono::milliseconds wait)
{
   const auto path = dir / dirLockName;
   const auto deadline = std::chrono::steady_clock::now() + wait;
   while (!tryLock(path)) {
      if (std::chrono::steady_clock::now() >= deadline) {
         taken_ = true;
         return;
      }
      std::this_thread::sleep_for(std::chrono::milliseconds(100));
   }
}

#ifdef _WIN32
bool DirLock::tryLock(const std::filesystem::path& path)
{
   //no sharing: nobody else can open the file while we have it
   auto handle = CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE,
      0, NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
   if (handle != INVALID_HANDLE_VALUE) {
      handle_ = handle;
      return true;
   }

   auto errorCode = GetLastError();
   if (errorCode == ERROR_SHARING_VIOLATION) {
      return false;
   }
   LOGWARN << "cannot lock " << path.string() << ", error: " << errorCode <<
      ". Going on without it";
   return true;
}

DirLock::~DirLock()
{
   if (handle_ != nullptr) {
      CloseHandle(handle_);
   }
}
#else
bool DirLock::tryLock(const std::filesystem::path& path)
{
   //O_CLOEXEC: ArmoryDB and bitcoind, which the bridge starts and may
   //outlive it, would otherwise keep the lock
   if (fd_ == -1) {
      fd_ = open(path.c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0644);
   }
   if (fd_ == -1 && errno == EACCES) {
      //the file may belong to another user, reading is enough to lock it
      fd_ = open(path.c_str(), O_RDONLY | O_CLOEXEC);
   }

   //flock and not fcntl: closing any other fd on the file drops the latter
   if (fd_ != -1 && flock(fd_, LOCK_EX | LOCK_NB) == 0) {
      return true;
   }
   auto errorCode = errno;
   if (fd_ != -1 && errorCode == EWOULDBLOCK) {
      return false;
   }
   LOGWARN << "cannot lock " << path.string() << ", error: " <<
      std::strerror(errorCode) << ". Going on without it";
   return true;
}

DirLock::~DirLock()
{
   if (fd_ != -1) {
      close(fd_);
   }
}
#endif

bool DirLock::isTaken() const
{
   return taken_;
}

/////////////////////////////////////////////////////////////////////////////
// FileUtils
bool FileUtils::pathExists(const std::filesystem::path& path, int mode)
{
   try {
      auto result = std::filesystem::status(path);
      if (result.type() == std::filesystem::file_type::not_found) {
         return false;
      }
      auto filePerms = result.permissions();

      //do we need read permission?
      if ((mode & 2) && (filePerms & std::filesystem::perms::owner_read) ==
         std::filesystem::perms::none) {
         return false;
      }

      //do we need write permission?
      if ((mode & 4) && (filePerms & std::filesystem::perms::owner_write) ==
         std::filesystem::perms::none) {
         return false;
      }

      //do we need exec permissions
      if ((mode & 8) && (filePerms & std::filesystem::perms::owner_exec) ==
         std::filesystem::perms::none) {
         return false;
      }
      return true;
   } catch (const std::filesystem::filesystem_error&) {
      //throw, invalid path/file doesnt exist
      return false;
   }
}

////
bool FileUtils::isFile(const std::filesystem::path& path)
{
   auto result = std::filesystem::status(path);
   return result.type() == std::filesystem::file_type::regular;
}

////
bool FileUtils::isDir(const std::filesystem::path& path, int mode)
{
   auto result = std::filesystem::status(path);
   if (result.type() != std::filesystem::file_type::directory) {
      return false;
   }
   auto filePerms = result.permissions();

   //do we need read permission?
   if ((mode & 2) && (filePerms & std::filesystem::perms::owner_read) ==
      std::filesystem::perms::none) {
      LOGERR << "lacking read permission for folder " << path.string();
      return false;
   }

   //do we need write permission?
   if ((mode & 4) && (filePerms & std::filesystem::perms::owner_write) ==
      std::filesystem::perms::none) {
      LOGERR << "lacking write permission for folder " << path.string();
      return false;
   }
   return true;
}

////
int FileUtils::removeDirectory(const std::filesystem::path& path)
{
   if (!isDir(path, 4)) {
      return -1;
   }

   std::error_code ec;
   if (std::filesystem::remove_all(path, ec) == UINTMAX_MAX) {
      return -1;
   }
   return 0;
}

////
void FileUtils::createDirectory(const std::filesystem::path& path)
{
   //recursively create directory, inherit parent rights where applicable
   if (path.empty()) {
      return;
   }

   auto result = std::filesystem::status(path);
   if (result.type() == std::filesystem::file_type::directory) {
      //directory exists, nothing to do
      return;
   } else if (result.type() != std::filesystem::file_type::not_found) {
      //something that isn't a directory exists under this path, throw
      throw std::runtime_error("path is not a directory: " + path.string());
   }

   //check parent exists
   auto parent = path.parent_path();
   createDirectory(parent);
   std::filesystem::create_directory(path, parent);
}

////////////////////////////////////////////////////////////////////////////////
// This got more complicated when Bitcoin Core 0.8 switched from
// blk0001.dat to blocks/blk00000.dat
std::filesystem::path FileUtils::getBlkFilename(
   const std::filesystem::path& path, uint32_t fblkNum)
{
   /// Update:  It's been enough time since the hardfork that just about
   //           everyone must've upgraded to 0.8+ by now... remove pre-0.8
   //           compatibility.
   return path / std::format(blkFileNumTemplace, fblkNum);
}

///
uint32_t FileUtils::blkPathToIntID(const std::filesystem::path& path)
{
   auto stem = path.stem().string();
   if (stem.size() < 8 ||
      strncmp(stem.c_str(), blkFilePrefix.data(), 3)) {
      throw std::runtime_error("invalid filename");
   }

   std::string substr{stem.c_str() + 3, 5};
   return std::stoi(substr);
}

////////////////////////////////////////////////////////////////////////////////
size_t FileUtils::getFileSize(const std::filesystem::path& path)
{
   try {
      return std::filesystem::file_size(path);
   } catch (const std::filesystem::filesystem_error&) {
      return SIZE_MAX;
   }
}

////////////////////
// Simple method for copying files (works in all OS, probably not efficient)
// This only used in tests so far
bool FileUtils::copy(const std::filesystem::path& src,
   const std::filesystem::path& dst, size_t nbytes)
{
   //TODO: force unbuffered read
   auto srcsz = getFileSize(src);
   if (srcsz == SIZE_MAX) {
      return false;
   }
   srcsz = std::min(srcsz, nbytes);
   std::vector<char> buffer(srcsz);

   std::ifstream is(src, std::ios::in  | std::ios::binary);
   is.read(buffer.data(), srcsz);

   std::ofstream os(dst, std::ios::out | std::ios::binary);
   os.write(buffer.data(), srcsz);
   os.flush();
   return true;
}

////
bool FileUtils::append(const std::filesystem::path& src,
   const std::filesystem::path& dst)
{
   if (!pathExists(dst, 2)) {
      return false;
   }

   auto srcsz = getFileSize(src);
   if (srcsz == SIZE_MAX) {
      return false;
   }
   std::vector<char> buffer(srcsz);

   std::ifstream is(src.c_str(), std::ios::in  | std::ios::binary);
   is.read(buffer.data(), srcsz);

   std::ofstream os(dst.c_str(), std::ios::app | std::ios::binary);
   os.write(buffer.data(), srcsz);
   os.flush();
   return true;
}

////
std::filesystem::path FileUtils::getUserHomePath()
{
#ifdef _WIN32
   return std::filesystem::path(std::getenv("APPDATA"));
#else
   const char* home = std::getenv("HOME");
   if (home != nullptr && *home != '\0') {
      return std::filesystem::path{home};
   }

   //no HOME (or an empty one, which would make the path relative): take
   //the user's home folder from the password database instead
   long bufSize = sysconf(_SC_GETPW_R_SIZE_MAX);
   std::vector<char> buf(bufSize > 0 ? bufSize : 16384);
   struct passwd pwd;
   struct passwd* result = nullptr;
   int rc;
   while ((rc = getpwuid_r(getuid(), &pwd, buf.data(), buf.size(),
      &result)) == ERANGE && buf.size() < 1024 * 1024) {
      //the entry doesn't fit, the size above is only a hint
      buf.resize(buf.size() * 2);
   }
   if (rc == 0 && result != nullptr && result->pw_dir != nullptr &&
      *result->pw_dir != '\0') {
      return std::filesystem::path{result->pw_dir};
   }
   throw std::runtime_error(
      "HOME is not set and no home folder was found for the user");
#endif
}

std::filesystem::path FileUtils::appendTagToPath(
   const std::filesystem::path& orig, const std::string& tag)
{
   auto taggedName = std::filesystem::path{
      orig.stem().string() + tag + orig.extension().string()};
   auto origCopy = orig;
   return origCopy.replace_filename(taggedName);
}

/////////////////////////////////////////////////////////////////////////////
// BlockDataFileMap
BlockDataFileMap::BlockDataFileMap(
   const std::filesystem::path& path) :
   fileMap_(path)
{}

BlockDataFileMap::~BlockDataFileMap()
{}

const uint8_t* BlockDataFileMap::data() const
{
   return fileMap_.ptr();
}

size_t BlockDataFileMap::size() const
{
   return fileMap_.size();
}

bool BlockDataFileMap::valid() const
{
   return fileMap_.isValid();
}
