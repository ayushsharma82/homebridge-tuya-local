'use strict';

const assert = require('assert');
const EventEmitter = require('events');
const hap = require('@homebridge/hap-nodejs');
const CustomMultiOutletAccessory = require('../lib/CustomMultiOutletAccessory');
const MultiOutletAccessory = require('../lib/MultiOutletAccessory');
const OilDiffuserAccessory = require('../lib/OilDiffuserAccessory');
const RGBTWOutletAccessory = require('../lib/RGBTWOutletAccessory');
const SwitchAccessory = require('../lib/SwitchAccessory');
const createEnergyCharacteristics = require('../lib/EnergyCharacteristics');

const {Characteristic, Service} = hap;
const fixtures = [
    {
        name: 'MultiOutlet',
        Accessory: MultiOutletAccessory,
        config: {outletCount: 2},
        state: {'1': true, '2': false},
        services: [
            [Service.Outlet, 'outlet 1', Characteristic.On, true],
            [Service.Outlet, 'outlet 2', Characteristic.On, false]
        ]
    },
    {
        name: 'CustomMultiOutlet',
        Accessory: CustomMultiOutletAccessory,
        config: {outlets: [{name: 'First', dp: 7}, {name: 'Second', dp: 9}]},
        state: {'7': true, '9': false},
        services: [
            [Service.Outlet, 'outlet 7', Characteristic.On, true],
            [Service.Outlet, 'outlet 9', Characteristic.On, false]
        ]
    },
    {
        name: 'Switch',
        Accessory: SwitchAccessory,
        config: {switchCount: 2},
        state: {'1': true, '2': false},
        services: [
            [Service.Switch, 'switch 1', Characteristic.On, true],
            [Service.Switch, 'switch 2', Characteristic.On, false]
        ]
    },
    {
        name: 'RGBTWOutlet',
        Accessory: RGBTWOutletAccessory,
        state: {'1': false, '2': 'white', '3': 180, '4': 90, '5': '000001000100', '101': true},
        services: [
            [Service.Outlet, 'outlet', Characteristic.On, true],
            [Service.Lightbulb, 'lightbulb', Characteristic.On, false]
        ]
    },
    {
        name: 'OilDiffuser',
        Accessory: OilDiffuserAccessory,
        config: {manufacturer: 'Fixture'},
        state: {'1': false, '2': '1', '5': true, '6': 'colour', '8': '000001000100', '9': 100},
        services: [
            [Service.HumidifierDehumidifier, 'humidifier', Characteristic.Active, Characteristic.Active.INACTIVE],
            [Service.Lightbulb, 'lightbulb', Characteristic.On, true]
        ]
    }
];

function verify(PlatformAccessory, label) {
    const fixtureHap = Object.assign({}, hap, {EnergyCharacteristics: createEnergyCharacteristics(hap)});
    const log = Object.assign(function() {}, {info() {}, debug() {}});
    for (const {name, Accessory, config, state, services} of fixtures) {
        for (const cached of [false, true]) {
            const accessory = new PlatformAccessory(name, hap.uuid.generate(name));
            const existingServices = cached ? services.map(([service, subtype]) => accessory.addService(service, name, subtype)) : [];
            const device = Object.assign(new EventEmitter(), {
                context: Object.assign({name}, config),
                state: Object.assign({}, state),
                _connect() {}
            });
            const registrations = [];
            const platform = {
                log,
                api: {hap: fixtureHap},
                registerPlatformAccessories(registeredAccessory) {
                    registrations.push(registeredAccessory);
                }
            };
            new Accessory(platform, accessory, device, !cached);
            device.emit('change', device.state);

            assert.deepStrictEqual(registrations, cached ? [] : [accessory]);
            assert.strictEqual(accessory.services.length, services.length + 1);
            services.forEach(([serviceType, subtype, characteristic, expectedValue], index) => {
                const service = accessory.services.find(candidate => candidate.UUID === serviceType.UUID && candidate.subtype === subtype);
                assert(service, name + ' is missing service ' + subtype);
                if (cached) assert.strictEqual(service, existingServices[index]);
                assert.strictEqual(service.getCharacteristic(characteristic).value, expectedValue, name + ' ' + subtype);
            });
        }
    }
    console.log('PASS: ' + label + ' creates and reuses services by subtype for all five accessory types');
}

// Model the two Homebridge PlatformAccessory API shapes with real HAP services.
class LegacyPlatformAccessory extends hap.Accessory {
    getServiceByUUIDAndSubType(service, subtype) {
        return super.getServiceById(service, subtype);
    }
}
LegacyPlatformAccessory.prototype.getServiceById = undefined;

assert.strictEqual(hap.Accessory.prototype.getServiceByUUIDAndSubType, undefined);
verify(hap.Accessory, 'getServiceById');
verify(LegacyPlatformAccessory, 'getServiceByUUIDAndSubType');
