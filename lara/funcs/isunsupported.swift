//
//  isunsupported.swift
//  lara
//
//  Created by ruter on 30.03.26.
//

import UIKit
import Darwin

func devicemachine() -> String {
    var sysinfo = utsname()
    uname(&sysinfo)

    let mirror = Mirror(reflecting: sysinfo.machine)
    return mirror.children.reduce("") { identifier, element in
        guard let value = element.value as? Int8, value != 0 else { return identifier }
        return identifier + String(UnicodeScalar(UInt8(value)))
    }
}

func hasmie() -> Bool {
    let machine = devicemachine()
    
    if machine.contains("iPhone18,") {
        return true
    }
    
    return false
}

func isunsupported() -> Bool {
    let v = ProcessInfo.processInfo.operatingSystemVersion
    
    if v.majorVersion < 16 {
        return true
    }
    
    // libkrw research ports: iPhone17,5 on iOS 27.0 (24A435) and
    // iPhone15,3 (iPhone 14 Pro Max) on iOS 27.0.1 (24A446).
    if v.majorVersion == 27 {
        let machine = devicemachine()
        if machine == "iPhone17,5" {
            if v.minorVersion != 0 || v.patchVersion != 0 { return true }
        } else if machine == "iPhone15,3" {
            if v.minorVersion != 0 || v.patchVersion != 1 { return true }
        } else {
            return true
        }
    }
    
    if v.majorVersion > 27 {
        return true
    }
    
    if v.majorVersion == 26 {
        if v.minorVersion > 0 { return true }
        if v.minorVersion == 0 && v.patchVersion > 1 { return true }
    }
    
    if hasmie() {
        return true
    }
    
    if isdebugged() {
        return true
    }
    
    return false
}
